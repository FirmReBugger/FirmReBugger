# Rebuilding riot-gnrc-networking (FirmBenchX)

```sh
./build.sh --verify
```

The FirmBench `riot_gnrc_networking` recipe without `remove_checksums.patch`:
ICMPv6, UDP, and TCP checksum validation stays in place, so fuzzer-generated
packets must carry valid checksums to reach the parsing code the bugs are in.
Every other patch, the RIOT commit, the backports, the board, and the build
image are unchanged; see `FirmBench/riot_gnrc_networking/rebuild/README.md`.

Only the three checksum checks differ. RAM layout and every function holding a
Raven are instruction-for-instruction identical to the FirmBench build; the
Raven reflection points and the fuzzer config symbol tables were moved to this
binary's addresses (SHA-256 in `checked-in.sha256`).
