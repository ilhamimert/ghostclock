# GhostClock — üst düzey build
#
# Cargo workspace: core, link, correlator, fabric (platform-bağımsız, testli) +
# daemon (Linux hedefli). Paylaşımlı build dizini: ./target/
#
# Her platformda:            make test
# Gerçek kurulum (Ubuntu, kernel >=6.1):
#   sudo apt install clang llvm libelf-dev libbpf-dev zlib1g-dev pkg-config \
#        build-essential linux-tools-common linux-tools-$(uname -r) linuxptp
#   make vmlinux && make all && sudo make install

SHELL       := /bin/bash
BPF_DIR     := bpf
VMLINUX     := $(BPF_DIR)/vmlinux.h
PORTABLE    := -p ghostclock-core -p ghostclock-link -p ghostclock-correlator -p ghostclock-fabric

.PHONY: all vmlinux bpf test daemon correlator fabric fmt clippy check-assets \
        wsl-quickcheck wsl-selftest wsl-ptp-test wsl-tier0-test \
        wsl-tier0-reconnect-test wsl-tier1-test wsl-rtp-test wsl-l2-test \
        wsl-unicast-test wsl-phc-test wsl-recal-storage-test \
        wsl-bpf-integrity-test wsl-northbound-test wsl-fabric-test \
        install clean

all: test daemon correlator fabric

$(VMLINUX):
	./scripts/gen-vmlinux.sh $(VMLINUX)

vmlinux: $(VMLINUX)

# eBPF nesnesinin hızlı derleme kontrolü (asıl derleme daemon/build.rs'te).
bpf: $(VMLINUX)
	clang -O2 -g -target bpf -D__bpf__ -I$(BPF_DIR) \
		-c $(BPF_DIR)/ptp_probe.bpf.c -o /tmp/ptp_probe.o
	@echo "bpf OK -> /tmp/ptp_probe.o"

# Platform-bağımsız crate'ler — her yerde çalışır.
test:
	cargo test $(PORTABLE)

correlator:
	cargo build --release -p ghostclock-correlator

fabric:
	cargo build --release -p ghostclock-fabric

# Ajan ikilisi — YALNIZ Linux (libbpf-rs). Önce `make vmlinux` gerekir.
daemon:
	cargo build --release -p ghostclock-daemon

# Pano, alarm kuralları ve collector örneğindeki metrik adları.
check-assets:
	python3 scripts/check-metrics.py --self-test
	python3 scripts/check-metrics.py

# --- Linux/WSL2 uçtan uca testleri (çoğu sudo ister; bpf/vmlinux.h gerekir) ---
# Sabit netns/veth adları ve portlar kullanırlar: aynı anda TEK test çalıştırın.

# Ortam yeterliliği: BTF, araçlar, eBPF derleme/yükleme.
wsl-quickcheck:
	bash scripts/wsl-quickcheck.sh

# Uçtan uca: derle + gerçek eth0'a yükle + çalıştır + doğrula.
wsl-selftest:
	bash scripts/wsl-e2e-selftest.sh

# Gerçek ptp4l GM'e karşı Announce byte-offset parse doğrulaması.
wsl-ptp-test:
	bash scripts/wsl-ptp-protocol-test.sh

# Tier 0 (AF_UNIX): gerçek ptp4l'den veri ve port sayaçları.
wsl-tier0-test:
	bash scripts/wsl-tier0-test.sh

# Tier 0 otomatik yeniden bağlanma: ptp4l geç başlarsa ajan toparlanıyor mu?
wsl-tier0-reconnect-test:
	bash scripts/wsl-tier0-reconnect-test.sh

# Tier 1: soket damgası + SyncCorrelator (yazılım damgalı).
wsl-tier1-test:
	bash scripts/wsl-tier1-test.sh

# Sentetik RTP multicast ile kayıp/sırasızlık sayımı.
wsl-rtp-test:
	bash scripts/wsl-rtp-drain-test.sh

# Ajan -> mTLS -> korelasyon uçtan uca.
wsl-l2-test:
	bash scripts/wsl-l2-test.sh

# Unicast pazarlığı: Signaling sayaçları ve ptp4l'den paket çalınmaması.
wsl-unicast-test:
	bash scripts/wsl-unicast-test.sh

# PHC <-> sistem saati farkı, phc_ctl ile karşılaştırma.
wsl-phc-test:
	bash scripts/wsl-phc-test.sh

# Ham örnek kaydı ve yeniden kalibrasyon (~90 sn).
wsl-recal-storage-test:
	bash scripts/wsl-recal-storage-test.sh

# --bpf-hash, bpf_sha256 sabitlemesi ve program etiketi.
wsl-bpf-integrity-test:
	bash scripts/wsl-bpf-integrity-test.sh

# Webhook (HTTPS + HMAC), OTLP, bakım penceresi. sudo gerekmez.
wsl-northbound-test:
	bash scripts/wsl-northbound-test.sh

# UDP syslog -> fabric toplayıcısı -> korelasyon. sudo gerekmez.
wsl-fabric-test:
	bash scripts/wsl-fabric-test.sh

fmt:
	cargo fmt --all

clippy:
	cargo clippy --workspace --all-targets -- -D warnings

# Derlemez: önce `make all` (root altında cargo gerekmesin diye). `ghostclock`
# kullanıcı/grubu önceden oluşturulmalı. DİKKAT: /etc/ghostclock/*.toml
# örneklerle ÜZERİNE YAZILIR; düzenlediğiniz dosyaları önce yedekleyin.
install:
	install -Dm755 target/release/ghostclockd /usr/local/bin/ghostclockd
	install -Dm755 target/release/ghostclock-correlator /usr/local/bin/ghostclock-correlator
	install -Dm755 target/release/ghostclock-fabric /usr/local/bin/ghostclock-fabric
	install -Dm644 deploy/ghostclock.service /etc/systemd/system/ghostclock.service
	install -Dm644 deploy/ghostclock-correlator.service /etc/systemd/system/ghostclock-correlator.service
	install -Dm644 deploy/ghostclock-fabric.service /etc/systemd/system/ghostclock-fabric.service
	install -Dm640 -g ghostclock deploy/ghostclock.toml /etc/ghostclock/ghostclock.toml
	install -Dm640 -g ghostclock deploy/correlator.toml /etc/ghostclock/correlator.toml
	install -Dm640 -g ghostclock deploy/fabric.toml /etc/ghostclock/fabric.toml
	install -Dm644 deploy/99-ghostclock-ptp.rules /etc/udev/rules.d/99-ghostclock-ptp.rules
	@echo "udevadm control --reload && udevadm trigger --subsystem-match=ptp"
	@echo "systemctl daemon-reload && systemctl enable --now ghostclock"

clean:
	cargo clean
	rm -f $(VMLINUX) /tmp/ptp_probe.o
