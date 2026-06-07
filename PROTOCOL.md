# Stella Smart (com.yscoco.timingspray) BLE Protocol

Reverse-engineered from `com.yscoco.timingspray.apk` v2.0.2
(classes `BleUtil`, `SendDataUtils`, `TaskDataUtil`, `IssDataUtil`, `TaskDto`, `HomeDeviceActivity`).

## GATT identifiers

- Service UUID:        `0000FFF0-0000-1000-8000-00805F9B34FB`
- Write characteristic:  `0000FFF2-0000-1000-8000-00805F9B34FB`  (app writes commands here)
- Notify characteristic: `0000FFF1-0000-1000-8000-00805F9B34FB`  (device pushes responses here)

## Frame format

All frames start with header byte `0xAA` (signed -86 in the decompiled source).

```
byte[0]        = 0xAA                       (header)
byte[1]        = command code
byte[2]        = 0x07 (10-byte frames) or 0x08 (11-byte frames)  -- looks like a length/class tag
byte[3..N-2]   = payload
byte[N-1]      = checksum
```

Checksum (`IssDataUtil.issUtil`):
```
chk = byte[3]
for i in range(4, N-1):
    chk ^= byte[i]
byte[N-1] = chk
```
i.e. XOR of bytes[3..N-2] inclusive, written into the last byte.

## Outgoing commands (host -> device)

### 10-byte frames (byte[2] = 0x07)

| cmd (dec/hex) | name             | payload (byte[3..]) |
|---------------|------------------|---------------------|
| 6  / 0x06     | queryHour        | -                   |
| 4  / 0x04     | queryMinute      | -                   |
| 34 / 0x22     | queryPower (battery) | -               |
| 9  / 0x09     | querySprayNumber | -                   |
| 16 / 0x10     | querySwitch      | -                   |
| 11 / 0x0B     | resetRecord / sprayReset (reset refill counter) | - |
| 8  / 0x08     | sendSpray (instant spray / "spray on demand") | - |
| 13 / 0x0D     | switchMachine (power on/off) | byte[3] = 1 (on) / 0 (off) |
| 14 or 15      | timingShutdown   | byte[1]=14 if off / 15 if on; byte[3] = interval enum (0-3, see below) |
| 36 / 0x24     | setTime (sync RTC) | byte[3]=year-2000, [4]=month, [5]=day, [6]=hour, [7]=minute, [8]=second |

### 11-byte frames (byte[2] = 0x08)

| cmd (dec/hex) | name           | payload |
|---------------|----------------|---------|
| 41 / 0x29     | cancelTask     | byte[3] = task serial id |
| 40 / 0x28     | sendSingleTask / query tasks | byte[3] = 1 (query) |
| 39 / 0x27     | sendTask (write a schedule)  | see below |

`sendTask(TaskDto)` payload layout:
```
byte[3] = serId | (isOpen << 7)      # bit7 = enabled flag, bits0-6 = schedule slot id
                                     # (special-case: for "single task" devices, byte[3]=1
                                     #  and cmd becomes 41 instead of 39 when turning it off)
byte[4] = startHour
byte[5] = startMinute
byte[6] = endHour
byte[7] = endMinute
byte[8] = cycle    -- 7-bit weekday bitmask (CONFIRMED via 3 live tests: disabling Sunday/
                      Monday/Wednesday individually and observing the resulting mask):
                        bit0 = Monday      bit4 = Friday
                        bit1 = Tuesday     bit5 = Saturday
                        bit2 = Wednesday   bit6 = Sunday
                        bit3 = Thursday
byte[9] = time     -- spray interval enum: 0 = 10 min, 1 = 20 min, 2 = 40 min
```

Interval enum used both for the schedule (`time`) and the main "spray interval" button
(`timingShutdown`, byte[3] 0-3 — note this one allows a 4th value, possibly an "off"/"continuous" option).

## Incoming notifications (device -> host), dispatched in `HomeDeviceActivity.dataTreating`

**Confirmed live against a real device (2026-06-07):**

There are two kinds of incoming frames:

1. **Query echoes** — the device replies to a query using the *same opcode* you sent,
   with the value placed at byte[3] (and byte[4] for 2-byte values). E.g. sending
   `queryBattery` (cmd 34, `aa220700000000000000`) gets back `aa22075a00000000005a`
   — cmd is still 34, byte[3]=0x5a=90 => battery is 90%.
2. **Unsolicited push notifications** — the device proactively reports state changes
   on a *different* opcode (these are the ones explicitly handled in `dataTreating`
   for live UI updates).

| byte[1] | kind | meaning | decoding |
|---------|------|---------|----------|
| 4  | echo | minutes value | byte[3] |
| 5  | push | heartbeat / no-op | handler is empty in the app; just ignore |
| 6  | echo | hour value | byte[3] |
| 8/9 | echo | spray count remaining | `count = (byte[3] << 8) | byte[4]` |
| 10 | push | spray count remaining (state-change push) | same decoding as above; `count == 2600` => empty/reset, `count >= 1950` => "running low" |
| 12 | push | switch/power state changed | byte[3] != 0 => ON |
| 16 | echo | switch/power state (query reply) | byte[3] != 0 => ON |
| 28 | push | schedule entry data | parsed by `TaskDto.transTask`: byte[3] bit7=enabled, bits0-6=serial id; [4]=startHour [5]=startMinute [6]=endHour [7]=endMinute [8]=cycle(weekday bitmask) [9]=interval enum |
| 34 | echo | battery level (query reply) | byte[3] = raw % |
| 35 | push | battery level changed | byte[3] = raw %; UI buckets: >60 => "high", >30 => "medium", else "low" |
| 36 | echo | set-time ack | all-zero payload acknowledgement |
| 37 | ? | unknown periodic push, seen live as `aa25071a1a070c2a2302` | not yet decoded — needs more captures to determine layout |
| 40 | push | schedule add ack | host re-queries with sendTask(1) |
| 42 | push | firmware version | 32-bit BE value at bytes[4..7]; displayed as `byte[5].byte[6].byte[7]` (confirmed live: `1.0.6`) |
| 43 | push | device requests time read-back | host echoes bytes[0..2] back to device |
| 44 | push | power-event log entry (with timestamp) | byte[3]=on/off, [4]=year-2000 [5]=month [6]=day [7]=hour [8]=minute [9]=second; host echoes bytes[0..3] back |

### Live capture sample (2026-06-07, firmware 1.0.6, MAC F0:B0:40:22:E7:A1)

```
-> query battery  aa220700000000000000
<- echo           aa22075a00000000005a   battery = 90%
-> query switch   aa100700000000000000
<- echo           aa100701000000000001   switch = ON
-> query spray    aa090700000000000000
<- echo           aa09070459000000005d   count = 1113
-> set time       aa24071a06070c2a231e   (2026-06-07 12:42:35)
<- ack            aa240000000000000000
<- push           aa2a0701000100060006   firmware = 1.0.6
<- push           aa0c0701000000000001   switch = ON
<- push           aa23075a00000000005a   battery = 90%
<- push           aa050702000000000002   heartbeat
<- push           aa0a070459000000005d   count = 1113
<- push           aa25071a1a070c2a2302   (cmd 37, undecoded)
```

## Confirmed empirically (live tests, 2026-06-07)

- **Weekday bitmask** (`cycle` byte): confirmed bit0=Mon ... bit6=Sun, by individually
  disabling Sunday (`0111111`), Monday (`1111110`), and Wednesday (`1111011`) in the app
  and observing which bit cleared each time. All three matched the Mon-first hypothesis.
- **Interval enum -> minutes**: confirmed 0=10min, 1=20min, 2=40min by sending
  `interval on <enum>` from the PC and checking what the official app displayed afterwards.

## Notes / things still to verify empirically

- The 4th interval-enum value (3) and the meaning of "off" in the `timingShutdown`
  on/off toggle — the official app's UI never exposes either, so their effect is unknown
  (exposed in the client as the experimental `xinterval` command).
- cmd 37 push notifications remain undecoded.
- Whether `connectGatt` needs bonding/pairing first, or works with a direct unauthenticated
  GATT connection (the decompiled code suggests no special auth/encryption layer — it's a
  plain XOR-checksummed text protocol, no crypto).
