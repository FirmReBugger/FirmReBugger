---
bug_id: FRB78
binary: Zepyhr_SocketCan
mcu: STM32L432KC
cwes: [CWE-476]
benchmarks: [FirmBench]
status: confirmed
summary: The CAN attach and send commands accept a frame-option flag as their final mandatory token, then read_id parses the next argv slot as an identifier without verifying that it exists.
---

# Bug Description

`canbus attach` and `canbus send` are registered with three mandatory tokens:
the subcommand, the device name and one more argument. An input such as
`canbus attach DEVICE -r` or `canbus send DEVICE -e` therefore passes the
shell framework's argument-count validation with the option flag in the last
mandatory slot.

`read_frame_options` consumes the flag and increments the argument cursor to
`argc`. Both handlers then call `read_id` without checking whether another
argument remains. `read_id` loads `argv[pos]`, which is the shell's NULL
`argv[argc]` terminator, and passes it to `strtol`.

The handlers must check the cursor against `argc` after consuming options and
reject the command unless an identifier string remains.
