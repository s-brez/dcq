# DCQ (Durable Capture Queue)

A high-performance, crash-tolerant capture log for low-latency use cases that don't tolerate silent data loss.

Designed for capture and replay of high-throughput streams, using inexpensive commodity hardware.

Built around DBN payloads, but will work equally with SBE and other small payload types.

[Examples](src/dcq/examples) - [(Un)safety notes](docs/safety/dcq/unsafe)

## Credits

- [Databento Binary Encoding](https://github.com/databento/dbn)
- [disruptor-rs](https://github.com/nicholassm/disruptor-rs)
- [Chronicle Queue](https://github.com/OpenHFT/Chronicle-Queue)
- [Aeron Archive](https://aeron.io/docs/aeron-archive/overview/)
- [HdrHistogram](https://github.com/HdrHistogram/HdrHistogram)
- [Google CRC32C](https://github.com/google/crc32c)
- [Jepsen’s NATS study](https://jepsen.io/analyses/nats-2.12.1)
