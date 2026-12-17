
import csv

import os

import re

import time

from concurrent.futures import ThreadPoolExecutor

from datetime import datetime



import yaml

from netmiko import ConnectHandler



DESIRED_FILE = "desired_state.yaml"

INVENTORY_FILE = "inventory.yaml"

CSV_HEADERS = [

    "timestamp",

    "cycle",

    "device",

    "code",

    "item",

    "expected",

    "actual",

    "status",

    "action",

]





def load_yaml(path):

    with open(path, "r", encoding="utf-8") as f:

        return yaml.safe_load(f)





def load_devices(inv_path):

    inv = load_yaml(inv_path)

    base_vars = inv.get("all", {}).get("vars", {})

    children = inv.get("all", {}).get("children", {})

    devices = []



    for group_name, group_data in children.items():

        role = "router" if group_name == "routers" else "switch"

        hosts = group_data.get("hosts", {}) or {}

        for dev_name, host_vars in hosts.items():

            merged = dict(base_vars)

            if isinstance(host_vars, dict):

                merged.update(host_vars)



            password = str(merged.get("ansible_password", ""))

            secret = str(merged.get("ansible_become_password", password))

            devices.append(

                {

                    "name": dev_name,

                    "role": role,

                    "netmiko": {

                        "device_type": "cisco_ios",

                        "host": merged["ansible_host"],

                        "username": merged["ansible_user"],

                        "password": password,

                        "secret": secret,

                        "timeout": 20,

                    },

                }

            )

    return devices





def check_hostname(conn, dev_name, xyz):

    expected = f"{dev_name}-{xyz}"

    prompt = conn.find_prompt().strip()

    actual = prompt.rstrip("#>").strip()

    status = "COMPLIANT" if actual == expected else "DRIFT"

    return {

        "code": "GS-01",

        "item": "hostname",

        "expected": expected,

        "actual": actual,

        "status": status,

    }





def check_syslog(conn, syslog_ip):

    expected = f"logging host {syslog_ip}"

    out = conn.send_command("show running-config | include logging host")

    pattern = rf"^\s*logging host {re.escape(syslog_ip)}\s*$"

    present = re.search(pattern, out, re.MULTILINE) is not None

    return {

        "code": "GS-02",

        "item": "syslog",

        "expected": expected,

        "actual": "present" if present else "missing",

        "status": "COMPLIANT" if present else "DRIFT",

    }





def check_loopback(conn, lb_policy):

    lb_name = lb_policy["name"]

    exp_ip = lb_policy["ip"]

    exp_mask = lb_policy["mask"]

    exp_desc = lb_policy["description"]

    expected = f"up {exp_ip}/{exp_mask} {exp_desc}"



    brief = conn.send_command(f"show ip interface brief | include {lb_name}")

    cfg = conn.send_command(f"show running-config interface {lb_name}")



    m_brief = re.search(

        rf"^{re.escape(lb_name)}\s+.+$", brief, re.MULTILINE | re.IGNORECASE

    )

    if "% Invalid input" in cfg or not m_brief:

        return {

            "code": "GS-03",

            "item": lb_name,

            "expected": expected,

            "actual": "missing",

            "status": "DRIFT",

        }



    issues = []

    brief_line = m_brief.group(0).lower()

    if "administratively down" in brief_line or re.search(

        r"^\s*shutdown\s*$", cfg, re.MULTILINE

    ):

        issues.append("shutdown")

    elif re.search(r"\bdown\b", brief_line):

        issues.append("down")



    m_ip = re.search(r"^\s*ip address\s+(\S+)\s+(\S+)\s*$", cfg, re.MULTILINE)

    if not m_ip:

        issues.append("no ip")

    elif (m_ip.group(1), m_ip.group(2)) != (exp_ip, exp_mask):

        issues.append(f"ip {m_ip.group(1)}/{m_ip.group(2)}")



    m_desc = re.search(r"^\s*description\s+(.+?)\s*$", cfg, re.MULTILINE)

    if not m_desc:

        issues.append("no desc")

    elif m_desc.group(1).strip() != exp_desc:

        issues.append(f"desc {m_desc.group(1).strip()}")



    if issues:

        actual = "; ".join(issues)

        status = "DRIFT"

    else:

        actual = "OK"

        status = "COMPLIANT"



    return {

        "code": "GS-03",

        "item": lb_name,

        "expected": expected,

        "actual": actual,

        "status": status,

    }





def check_vlan(conn, vlan_policy):

    vid = vlan_policy["id"]

    vname = vlan_policy["name"]

    out = conn.send_command(f"show vlan id {vid}")



    low = out.lower()

    m_vlan = re.search(rf"^\s*{vid}\s+(\S+)\s+\S+", out, re.MULTILINE)

    if "not found" in low or "invalid" in low or not m_vlan:

        actual = "missing"

        status = "DRIFT"

    else:

        actual_name = m_vlan.group(1)

        if actual_name == vname:

            actual = actual_name

            status = "COMPLIANT"

        else:

            actual = f"renamed to {actual_name}"

            status = "DRIFT"



    return {

        "code": "GS-04",

        "item": f"VLAN {vid}",

        "expected": vname,

        "actual": actual,

        "status": status,

    }





def poll_device(device, policy):

    name = device["name"]

    xyz = str(policy["npm_xyz"])

    syslog_ip = policy["syslog_server"]

    conn = None



    try:

        conn = ConnectHandler(**device["netmiko"])

        conn.enable()



        results = [

            check_hostname(conn, name, xyz),

            check_syslog(conn, syslog_ip),

        ]

        if device["role"] == "router":

            results.append(check_loopback(conn, policy["router_policy"]["loopback"]))

        else:

            results.append(check_vlan(conn, policy["switch_policy"]["vlan"]))



        for r in results:

            r["device"] = name

        return results

    except Exception as exc:

        err_msg = str(exc).splitlines()[0][:80] if str(exc) else type(exc).__name__

        return [

            {

                "device": name,

                "code": "CONN",

                "item": "ssh",

                "expected": "reachable",

                "actual": err_msg,

                "status": "UNREACHABLE",

            }

        ]

    finally:

        if conn is not None:

            try:

                conn.disconnect()

            except Exception:

                pass





def poll_all(devices, policy):

    with ThreadPoolExecutor(max_workers=len(devices)) as pool:

        nested = list(pool.map(lambda d: poll_device(d, policy), devices))

    flat = []

    for item in nested:

        flat.extend(item)

    return flat





def ensure_csv_header(csv_path):

    if not os.path.exists(csv_path) or os.path.getsize(csv_path) == 0:

        with open(csv_path, "w", newline="", encoding="utf-8") as f:

            writer = csv.DictWriter(f, fieldnames=CSV_HEADERS)

            writer.writeheader()





def append_csv_rows(csv_path, rows):

    with open(csv_path, "a", newline="", encoding="utf-8") as f:

        writer = csv.DictWriter(f, fieldnames=CSV_HEADERS)

        writer.writerows(rows)





def main():

    policy = load_yaml(DESIRED_FILE)

    devices = load_devices(INVENTORY_FILE)

    xyz = str(policy["npm_xyz"])

    poll_interval = int(policy["guardian"]["poll_interval"])

    csv_path = f"monitoring_log_{xyz}.csv"



    ensure_csv_header(csv_path)

    cycle = 0



    try:

        while True:

            cycle += 1

            start = time.time()

            ts = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

            results = poll_all(devices, policy)

            elapsed = time.time() - start



            print(f"\n=== Cycle {cycle} ({ts}) ===", flush=True)

            csv_rows = []

            for r in results:

                tag = "[OK]" if r["status"] == "COMPLIANT" else f"[{r['status']}]"

                print(

                    f"  {tag:13s} {r['device']:5s} {r['code']} {r['item']:12s} "

                    f"expected={r['expected']} actual={r['actual']}",

                    flush=True,

                )

                csv_rows.append(

                    {

                        "timestamp": ts,

                        "cycle": cycle,

                        "device": r["device"],

                        "code": r["code"],

                        "item": r["item"],

                        "expected": r["expected"],

                        "actual": r["actual"],

                        "status": r["status"],

                        "action": "NONE",

                    }

                )



            append_csv_rows(csv_path, csv_rows)

            print(f"polled {len(devices)} devices in {elapsed:.2f}s", flush=True)

            time.sleep(poll_interval)

    except KeyboardInterrupt:

        print("\nGuardian stopped by user.", flush=True)





if __name__ == "__main__":

    main()

