# 🚀 Rusty Socks - Roadmap

## Vision
Make Rusty Socks the reference WebSocket server for applications requiring security, performance, and scalability.

## Licensing
Rusty Socks is released under the **MIT License** to maximize adoption and community use. This open-source licensing choice supports integration in both commercial and non-commercial projects with minimal friction.

## ✅ Phase 1 - Foundation (Completed)
- Functional WebSocket server with room-based messaging
- Robust JWT/CSRF authentication
- Multi-tier rate limiting
- Protection against common attacks (XSS, Unicode, timing)
- TLS support with certificate validation
- Comprehensive security logging

## 🔄 Phase 2 - Production Ready (In Progress)
### Goal: Prepare for production deployment

**2.1 Observability** (1-2 weeks)
- Integrate Prometheus metrics
- Add detailed health checks
- Configure Grafana dashboards

**2.2 Documentation** (1 week)
- Secure deployment guide
- Complete API documentation
- Client integration examples

**2.3 Testing & CI/CD** (2 weeks)
- Integration test suite
- Performance benchmarks
- Automated security pipeline

## 📋 Backlog - v0.3.0

**Public API**
- [ ] Migrate public timestamps away from Chrono. Test that messages and stored records from 0.2.x still deserialize with the same timestamps.
- [ ] Replace `UnboundedSender` in `Connection` and the session registration methods with bounded queues. Apply the same overflow policy as the WebSocket server.
- [ ] Document both API changes with migration examples for 0.2.x users.

**Dependencies**
- [ ] Review the remaining RustSec advisories for the native HTTP and TLS stack (`h2`, `rustls`, `rustls-webpki`).
- [ ] Review the Worker JWT backend separately (`crypto-bigint`, `curve25519-dalek`, `rsa`). Verify token validation on WebAssembly after upgrading.
- [ ] Run `cargo audit` again and document any unresolved advisories.

**Testing & CI**
- [ ] Stop the Worker's metrics alarm when the last client disconnects. Test that it restarts on reconnect.
- [ ] Fix the remaining Clippy warnings and run `cargo clippy --all-targets --all-features -- -D warnings`.
- [ ] Apply rustfmt in a separate commit and verify `cargo fmt --all -- --check`.

## 🌟 Phase 3 - Scalability (Q2 2025)
### Goal: Support thousands of concurrent connections

**3.1 Distributed Storage**
- Migrate to Redis/Valkey for clustering
- Shared sessions between instances
- Pub/Sub for synchronization

**3.2 Load Balancing**
- Multi-instance support
- Intelligent session affinity
- Horizontal auto-scaling

**3.3 Performance**
- Native WebSocket compression
- Optional Protocol Buffers
- Optimized connection pooling

## 🔮 Phase 4 - Advanced Features (Q3 2025)
### Goal: Differentiation from competitors

**4.1 Enterprise Security**
- mTLS support (mutual authentication)
- HashiCorp Vault integration
- SOC2/HIPAA compliant audit logs

**4.2 Intelligence**
- ML anomaly detection
- Auto-ban suspicious behavior
- Load prediction

**4.3 Ecosystem**
- Official SDKs (JS, Python, Go)
- Community plugins
- Extension marketplace

## 💡 Community Ideas
- **WebRTC Bridge**: Real-time video/audio support
- **GraphQL Subscriptions**: Modern WebSocket alternative
- **Edge Computing**: Cloudflare Workers deployment
- **IoT Gateway**: MQTT bridging support

## How to Contribute?
1. Choose a roadmap item that interests you
2. Open an issue to discuss implementation
3. Submit a PR with tests and documentation
4. Join discussions on architectural decisions

## Current Priorities
1. **Stability**: Fix all critical bugs
2. **Performance**: Optimize for 10k+ connections
3. **Documentation**: Facilitate adoption
4. **Community**: Build a healthy ecosystem

---

*This roadmap is a living document. Feel free to propose your ideas via GitHub issues!*