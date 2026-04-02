# goflow2: NFv9 `Count` Field Bug

## Problem

goflow2 errors with `unexpected EOF` when parsing valid NFv9 packets.

## Root Cause

The NFv9 header `Count` field is the total number of flow records (templates + data records), **not** the number of FlowSets. goflow2 uses `Count` as the FlowSet iteration limit, so when records > flowsets, it over-iterates and tries to parse padding/garbage as a FlowSet header.

**Bug location:** `DecodeMessageCommon` in `decoders/netflow/netflow.go`:

```go
for i := 0; ((i < int(size) && version == 9) || (uint16(read) < size && version == 10)) && payload.Len() > 0; i++ {
```

## Suggested Fix

Check for at least 4 bytes (minimum FlowSet header) instead of `> 0`:

```go
payload.Len() >= 4
```

Or drop the count-based bound for NFv9 entirely, since `Count` doesn't represent FlowSets:

```go
for i := 0; ((version == 9) || (uint16(read) < size && version == 10)) && payload.Len() >= 4; i++ {
```

## Running

```bash
go test -v ./...
```
