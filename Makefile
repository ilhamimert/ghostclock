# GhostClock — üst düzey build
#
# Cargo workspace: core (platform-bağımsız, testli) + daemon (Linux hedefli).
# Workspace paylaşımlı build dizini kullanır: ./target/ (daemon/target/ DEĞİL).
#
# Her platformda:            make test
# Gerçek kurulum (Ubuntu, kernel >=6.1):
#   sudo apt install clang llvm libelf-dev libbpf-dev pkg-config build-essential \
#        linux-tools-common linux-tools-$(uname -r) linuxptp
#   make vmlinux && make daemon && sudo make install

SHELL       := /bin/bash
BPF_DIR     := bpf
VMLINUX     := $(BPF_DIR)/vmlinux.h

.PHONY: all vmlinux bpf test daemon wsl-selftest wsl-ptp-test wsl-tier0-test \
        wsl-tier0-reconnect-test wsl-tier1-test wsl-rtp-test fmt clippy install clean

all: test daemon correlator

$(VMLINUX):
	./scripts/gen-vmlinux.sh $(VMLINUX)

vmlinux: $(VMLINUX)

# eBPF nesnesinin hızlı sözdizim kontrolü (tc.rs onu henüz gerçekten kullanmıyor).
bpf: $(VMLINUX)
	clang -O2 -g -target bpf -D__bpf__ -I$(BPF_DIR) \
		-c $(BPF_DIR)/ptp_probe.bpf.c -o /tmp/ptp_probe.o
	@echo "bpf OK -> /tmp/ptp_probe.o"

# Platform-bağımsız crate'ler — her yerde çalışır.
test:
	cargo test -p ghostclock-core -p ghostclock-link -p ghostclock-correlator

correlator:
	cargo build --release -p ghostclock-correlator

# Ajan -> mTLS -> korelasyon uçtan uca.
wsl-l2-test:
	bash scripts/wsl-l2-test.sh

# Ajan ikilisi — YALNIZ Linux (libbpf-rs). Önce `make vmlinux` gerekir.
daemon:
	cargo build --release -p ghostclock-daemon

# Uçtan uca: gerçek derle + gerçek eth0'a yükle + gerçek çalıştır + doğrula
# (WSL2'de doğrulandı). sudo gerektirir.
wsl-selftest:
	bash scripts/wsl-e2e-selftest.sh

# Gerçek ptp4l GM'e karşı Announce byte-offset parse doğrulaması (WSL2'de
# doğrulandı — clockClass/grandmasterIdentity/offsetScaledLogVariance birebir
# eşleşti). sudo + veth/netns gerektirir.
wsl-ptp-test:
	bash scripts/wsl-ptp-protocol-test.sh

# Tier 0 (AF_UNIX SOCK_DGRAM) uçtan uca: gerçek ptp4l'e bağlan, gerçek veri çek,
# Health Engine'e besle (WSL2'de doğrulandı). sudo + veth gerektirir.
wsl-tier0-test:
	bash scripts/wsl-tier0-test.sh

# Tier 0 otomatik yeniden bağlanma: ptp4l geç başlarsa ajan kendini toparlıyor mu?
wsl-tier0-reconnect-test:
	bash scripts/wsl-tier0-reconnect-test.sh

# Tier 1 (SyncCorrelator t1 çözümü, gerçek two-step trafiğiyle; hwts.rs'in
# kendi soket teslimatı bu ortamda doğrulanamadı — bkz README).
wsl-tier1-test:
	bash scripts/wsl-tier1-test.sh

# tc.rs::drain_rtp gerçek sentetik RTP multicast trafiğiyle (45/45 doğrulandı).
wsl-rtp-test:
	bash scripts/wsl-rtp-drain-test.sh

fmt:
	cargo fmt

clippy:
	cargo clippy --workspace --all-targets -- -D warnings

install: daemon correlator
	install -Dm755 target/release/ghostclock-correlator /usr/local/bin/ghostclock-correlator
	install -Dm644 deploy/ghostclock-correlator.service /etc/systemd/system/ghostclock-correlator.service
	install -Dm640 deploy/correlator.toml /etc/ghostclock/correlator.toml
	install -Dm755 target/release/ghostclockd /usr/local/bin/ghostclockd
	install -Dm644 deploy/ghostclock.service /etc/systemd/system/ghostclock.service
	install -Dm640 deploy/ghostclock.toml /etc/ghostclock/ghostclock.toml
	@echo "systemctl daemon-reload && systemctl enable --now ghostclock"

clean:
	cargo clean
	rm -f $(VMLINUX) /tmp/ptp_probe.o
