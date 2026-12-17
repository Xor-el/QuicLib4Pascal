# Fuzzer regression corpus

Every `*.hex` here is replayed by each fuzzer run, one `target=hex` input per line, and must have a
clean outcome: accepted or refused, with no crash, no hang and no exception escaping a decoder, a
typed `EBaseQuicException` included. A crashing input is added here and kept once it is fixed.
Don't delete an entry unless its parser surface is removed.
