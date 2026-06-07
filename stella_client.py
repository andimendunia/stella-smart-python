#!/usr/bin/env python3
"""
Linux/PC client for the Stella Smart spray device, based on reverse-engineering
com.yscoco.timingspray.apk (see PROTOCOL.md in this directory).

Requires: pip install bleak
Usage examples:
    python3 stella_client.py scan
    python3 stella_client.py connect AA:BB:CC:DD:EE:FF
"""
import asyncio
import sys
from datetime import datetime

from bleak import BleakClient, BleakScanner

SERVICE_UUID = "0000fff0-0000-1000-8000-00805f9b34fb"
CHA_WRITE = "0000fff2-0000-1000-8000-00805f9b34fb"
CHA_NOTIFY = "0000fff1-0000-1000-8000-00805f9b34fb"

HEADER = 0xAA


def checksum(frame: bytearray) -> int:
    chk = frame[3]
    for b in frame[4:-1]:
        chk ^= b
    return chk & 0xFF


def build_frame(cmd: int, payload: bytes = b"", total_len: int = 10, class_byte: int = 0x07) -> bytes:
    frame = bytearray(total_len)
    frame[0] = HEADER
    frame[1] = cmd
    frame[2] = class_byte
    for i, b in enumerate(payload):
        frame[3 + i] = b & 0xFF
    frame[-1] = checksum(frame)
    return bytes(frame)


# ---- Command builders (mirrors SendDataUtils / TaskDataUtil) ----

def cmd_query_hour():
    return build_frame(6)

def cmd_query_minute():
    return build_frame(4)

def cmd_query_battery():
    return build_frame(34)

def cmd_query_spray_count():
    return build_frame(9)

def cmd_query_switch():
    return build_frame(16)

def cmd_reset_refill():
    return build_frame(11)

def cmd_instant_spray():
    return build_frame(8)

def cmd_power(on: bool):
    return build_frame(13, bytes([1 if on else 0]))

# Confirmed empirically against the official app's displayed "spray interval" setting.
# (enum 3 exists in the protocol but its real-world meaning is still unknown.)
INTERVAL_MINUTES_TO_ENUM = {10: 0, 20: 1, 40: 2}
INTERVAL_ENUM_TO_MINUTES = {v: k for k, v in INTERVAL_MINUTES_TO_ENUM.items()}

def cmd_spray_interval(on: bool, interval_enum: int):
    """interval_enum: 0/1/2 -> 10/20/40 minutes (confirmed); 3 = unknown"""
    return build_frame(15 if on else 14, bytes([interval_enum]))

def cmd_spray_interval_minutes(on: bool, minutes: int):
    """Friendlier entry point: pass the real minute value (10/20/40) instead of the raw enum."""
    if minutes not in INTERVAL_MINUTES_TO_ENUM:
        raise ValueError(f"unsupported interval {minutes} min - must be one of {sorted(INTERVAL_MINUTES_TO_ENUM)}")
    return cmd_spray_interval(on, INTERVAL_MINUTES_TO_ENUM[minutes])

def cmd_set_time(dt: datetime = None):
    dt = dt or datetime.now()
    payload = bytes([dt.year - 2000, dt.month, dt.day, dt.hour, dt.minute, dt.second])
    return build_frame(36, payload)

def cmd_cancel_task(serial_id: int):
    return build_frame(41, bytes([serial_id]), total_len=11, class_byte=0x08)

def cmd_query_tasks():
    return build_frame(40, bytes([1]), total_len=11, class_byte=0x08)

def cmd_send_task(serial_id: int, enabled: bool, start_h: int, start_m: int,
                  end_h: int, end_m: int, weekday_mask: int, interval_enum: int):
    """
    weekday_mask: 7-bit bitmask, bit0..bit6 (verify day order empirically against the app)
    interval_enum: 0=10min, 1=20min, 2=40min
    """
    id_byte = (serial_id & 0x7F) | (0x80 if enabled else 0x00)
    payload = bytes([id_byte, start_h, start_m, end_h, end_m, weekday_mask, interval_enum])
    return build_frame(39, payload, total_len=11, class_byte=0x08)


# Confirmed empirically (live tests, 2026-06-07): disabling Sunday/Monday/Wednesday
# individually in the official app and observing which bit cleared in the resulting mask.
WEEKDAY_BITS = ["Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"]

def weekday_mask(*days: str) -> int:
    """Build a cycle bitmask from day names, e.g. weekday_mask('Mon','Wed','Fri')."""
    mask = 0
    for d in days:
        mask |= 1 << WEEKDAY_BITS.index(d[:3].title())
    return mask

def parse_hhmm(s: str):
    """Parses 'H:MM' or 'HH:MM' into (hour, minute) ints."""
    h, m = s.split(":")
    return int(h), int(m)

def parse_days(s: str) -> int:
    """Parses 'all' / 'none' / comma-separated day names into a cycle bitmask."""
    s = s.strip().lower()
    if s == "all":
        return 0x7F
    if s == "none":
        return 0
    return weekday_mask(*[d.strip() for d in s.split(",") if d.strip()])

def decode_weekday_mask(mask: int) -> str:
    active = [WEEKDAY_BITS[i] for i in range(7) if mask & (1 << i)]
    return "every day" if len(active) == 7 else (",".join(active) if active else "none")


def decode_schedule_entry(data: bytes) -> str:
    """Decodes the TaskDto-style payload shared by cmd 28 (push) and cmd 40 (query echo)."""
    enabled = bool(data[3] & 0x80)
    serial = data[3] & 0x7F
    interval_enum = data[9]
    minutes = INTERVAL_ENUM_TO_MINUTES.get(interval_enum, f"enum {interval_enum} (unknown)")
    return (f"schedule #{serial}: {'ENABLED' if enabled else 'disabled'}, "
            f"{data[4]:02d}:{data[5]:02d}-{data[6]:02d}:{data[7]:02d}, "
            f"every {minutes} min, days={decode_weekday_mask(data[8])}")


# ---- Notification decoding (mirrors HomeDeviceActivity.dataTreating) ----

def decode_notification(data: bytes):
    if len(data) < 4 or data[0] != HEADER:
        return f"unrecognized frame: {data.hex()}"
    cmd = data[1]
    # Query-echo responses: device replies on the SAME opcode as the query, value in byte[3](/[4])
    if cmd == 34:
        return f"[query echo] battery = {data[3]}%"
    if cmd == 16:
        return f"[query echo] switch state = {'ON' if data[3] != 0 else 'OFF'}"
    if cmd == 6:
        return f"[query echo] hour = {data[3]}"
    if cmd == 36 and data[3] == 0:
        return "set-time ack"
    if cmd == 5:
        return f"heartbeat/no-op (raw {data.hex()})"
    if cmd == 4:
        return f"minutes = {data[3]}"
    if cmd in (8, 9, 10):
        count = (data[3] << 8) | data[4]
        status = " (empty/reset)" if count == 2600 else (" (running low)" if count >= 1950 else "")
        tag = "[query echo] " if cmd == 9 else "[push] "
        return f"{tag}spray count remaining = {count}{status}"
    if cmd == 12:
        return f"[push] switch state = {'ON' if data[3] != 0 else 'OFF'}"
    if cmd == 28 or (cmd == 40 and len(data) >= 11 and data[2] == 0x08 and data[3] != 1):
        return f"[{'push' if cmd == 28 else 'query echo'}] {decode_schedule_entry(data)}"
    if cmd == 35:
        level = data[3]
        bucket = "high" if level > 60 else ("medium" if level > 30 else "low")
        return f"[push] battery = {level}% ({bucket})"
    if cmd == 42:
        return f"firmware version = {data[5]}.{data[6]}.{data[7]}"
    if cmd == 43:
        return f"device requests time read-back (raw {data.hex()})"
    if cmd == 44:
        on = data[3] != 0
        try:
            ts = datetime(2000 + data[4], data[5], data[6], data[7], data[8], data[9])
            return f"power event: {'ON' if on else 'OFF'} at {ts.isoformat()}"
        except ValueError:
            return f"power event: {'ON' if on else 'OFF'} (raw {data.hex()})"
    return f"cmd={cmd} raw={data.hex()}"


async def scan():
    print("Scanning for 5s...")
    devices = await BleakScanner.discover(timeout=5.0)
    for d in devices:
        print(f"{d.address}  {d.name}  rssi={d.rssi if hasattr(d, 'rssi') else '?'}")


async def connect_and_run(address: str):
    def on_notify(_, data: bytearray):
        print(f"<- NOTIFY {bytes(data).hex()}  :: {decode_notification(bytes(data))}")

    print("Locating device via scan...")
    device = await BleakScanner.find_device_by_address(address, timeout=15.0)
    if device is None:
        print(f"Could not find device {address}")
        return

    async with BleakClient(device) as client:
        print(f"Connected: {client.is_connected}")
        await client.start_notify(CHA_NOTIFY, on_notify)

        async def send(frame):
            print(f"-> {frame.hex()}")
            await client.write_gatt_char(CHA_WRITE, frame, response=True)

        # Each command: category, builder fn, arg hint (shown in listing & usage),
        # one-line description, and an optional longer help block for `help <command>`.
        COMMANDS = {
            "battery": dict(
                category="Status", args="", build=lambda a: cmd_query_battery(),
                desc="query the current battery level"),
            "switch": dict(
                category="Status", args="", build=lambda a: cmd_query_switch(),
                desc="query whether the device is powered on or off"),
            "count": dict(
                category="Status", args="", build=lambda a: cmd_query_spray_count(),
                desc="query the number of sprays remaining before refill"),
            "hour": dict(
                category="Status", args="", build=lambda a: cmd_query_hour(),
                desc="query the device's current hour reading"),
            "minute": dict(
                category="Status", args="", build=lambda a: cmd_query_minute(),
                desc="query the device's current minute reading"),
            "tasks": dict(
                category="Status", args="", build=lambda a: cmd_query_tasks(),
                desc="query the list of stored schedules"),

            "on": dict(
                category="Power & spray", args="", build=lambda a: cmd_power(True),
                desc="turn the device on"),
            "off": dict(
                category="Power & spray", args="", build=lambda a: cmd_power(False),
                desc="turn the device off",
                confirm="power the device off"),
            "spray": dict(
                category="Power & spray", args="", build=lambda a: cmd_instant_spray(),
                desc="trigger an instant spray right now"),
            "interval": dict(
                category="Power & spray", args="<10|20|40>",
                build=lambda a: cmd_spray_interval_minutes(True, int(a[0])),
                desc="set the timed auto-spray interval to N minutes (10/20/40)",
                long=("interval <minutes>\n"
                      "  <minutes>  - spray interval: 10, 20, or 40 minutes "
                      "(confirmed against the official app's display - this always enables it)\n"
                      "  example: interval 20   (auto-spray every 20 minutes)")),

            "task": dict(
                category="Schedules", args="<id> <0|1> <startH:M> <endH:M> <days> <10|20|40>",
                build=lambda a: cmd_send_task(
                    int(a[0]), a[1] == "1",
                    *parse_hhmm(a[2]), *parse_hhmm(a[3]),
                    parse_days(a[4]), INTERVAL_MINUTES_TO_ENUM[int(a[5])]),
                desc="create or overwrite a schedule slot (see 'help task' for arg breakdown)",
                confirm="overwrite a schedule slot",
                long=("task <id> <enabled> <start> <end> <days> <interval>\n"
                      "  <id>       - schedule slot number (0-based)\n"
                      "  <enabled>  - 1 to activate this schedule, 0 to store it disabled\n"
                      "  <start>    - start time as HH:MM (24h), e.g. 9:00\n"
                      "  <end>      - end time as HH:MM (24h), e.g. 21:00\n"
                      "  <days>     - comma-separated day names (Mon,Tue,Wed,Thu,Fri,Sat,Sun),\n"
                      "               or 'all' / 'none' as shortcuts\n"
                      "  <interval> - spray interval in minutes: 10, 20, or 40\n"
                      "  example: task 0 1 9:00 21:00 all 10\n"
                      "           (slot 0, enabled, 09:00-21:00, every day, spray every 10 min)\n"
                      "           task 1 1 18:00 20:00 Mon,Wed,Fri 20")),
            "cancel": dict(
                category="Schedules", args="<id>",
                build=lambda a: cmd_cancel_task(int(a[0])),
                desc="delete a schedule slot",
                confirm="cancel (delete) a schedule slot",
                long="cancel <id>\n  <id> - schedule slot number to remove\n  example: cancel 0"),

            "settime": dict(
                category="Maintenance", args="", build=lambda a: cmd_set_time(),
                desc="sync the device's clock to this PC's current date/time"),
            "resetrefill": dict(
                category="Maintenance", args="", build=lambda a: cmd_reset_refill(),
                desc="reset the refill/spray counter back to its starting value",
                confirm="reset the refill/spray counter back to its starting value"),

            "xinterval": dict(
                category="Experimental", args="<on|off> <enum 0-3>",
                build=lambda a: cmd_spray_interval(a[0] == "on", int(a[1])),
                desc="raw on/off + enum form of the interval command - 'off' meaning is unconfirmed",
                long=("xinterval <on|off> <enum>\n"
                      "  This is the raw underlying command behind 'interval': it lets you send the\n"
                      "  on/off bit (mapped to opcode 14/15) plus the raw enum value directly.\n"
                      "  <on|off>  - raw toggle bit; meaning of 'off' is NOT confirmed - the official\n"
                      "              app's UI has no visible 'off' state for this setting, so this\n"
                      "              may be vestigial or only used internally. Use with caution.\n"
                      "  <enum>    - 0=10min, 1=20min, 2=40min (confirmed); 3 = unknown\n"
                      "  example: xinterval on 1   (equivalent to 'interval 20')\n"
                      "           xinterval off 0  (experimental - unconfirmed effect)")),
            "raw": dict(
                category="Experimental", args="<hex bytes>",
                build=lambda a: bytes.fromhex(a[0]),
                desc="send a raw hex frame as-is (checksum is NOT auto-applied)",
                long=("raw <hex>\n"
                      "  Sends the given hex string verbatim as a GATT write - useful for probing\n"
                      "  unknown opcodes. You are responsible for the header/opcode/checksum bytes.\n"
                      "  example: raw aa220700000000000000   (manually crafted battery query)")),
        }
        # backwards-compatible flat dispatch table
        commands = {name: spec["build"] for name, spec in COMMANDS.items()}
        DESTRUCTIVE = {name: spec["confirm"] for name, spec in COMMANDS.items() if "confirm" in spec}

        def render_help():
            lines = ["Stella Smart interactive console — type a command, or 'help <command>' for details.", ""]
            order = ["Status", "Power & spray", "Schedules", "Maintenance", "Experimental"]
            sigs = {name: f"{name} {spec['args']}".rstrip() for name, spec in COMMANDS.items()}
            col_width = max(len(s) for s in sigs.values()) + 2
            for cat in order:
                entries = [(n, s) for n, s in COMMANDS.items() if s["category"] == cat]
                if not entries:
                    continue
                lines.append(f"{cat}:")
                for name, spec in entries:
                    lines.append(f"  {sigs[name]:<{col_width}} {spec['desc']}")
                lines.append("")
            lines.append("Other: help, help <command>, quit")
            return "\n".join(lines)

        help_text = render_help()
        print(help_text)

        loop = asyncio.get_event_loop()
        try:
            while True:
                line = await loop.run_in_executor(None, input, "stella> ")
                line = line.strip()
                if not line:
                    continue
                parts = line.split()
                name, args = parts[0].lower(), parts[1:]
                if name in ("quit", "exit"):
                    break
                if name == "help":
                    if args:
                        target = args[0].lower()
                        spec = COMMANDS.get(target)
                        if spec is None:
                            print(f"no such command '{target}'.")
                        else:
                            print(spec.get("long") or f"{target} {spec['args']}\n  {spec['desc']}")
                    else:
                        print(help_text)
                    continue
                if name not in commands:
                    print(f"unknown command '{name}'. type 'help' for a list.")
                    continue
                if name in DESTRUCTIVE:
                    desc = DESTRUCTIVE[name]
                    reply = await loop.run_in_executor(
                        None, input, f"This will {desc}. Type 'yes' to confirm: ")
                    if reply.strip().lower() != "yes":
                        print("cancelled.")
                        continue
                try:
                    frame = commands[name](args)
                except Exception as e:
                    print(f"error building command: {e}")
                    continue
                try:
                    await send(frame)
                except Exception as e:
                    print(f"error sending: {e}")
        except (KeyboardInterrupt, EOFError):
            pass


def main():
    if len(sys.argv) < 2:
        print(__doc__)
        return
    if sys.argv[1] == "scan":
        asyncio.run(scan())
    elif sys.argv[1] == "connect" and len(sys.argv) > 2:
        asyncio.run(connect_and_run(sys.argv[2]))
    else:
        print(__doc__)


if __name__ == "__main__":
    main()
