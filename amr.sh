cat > auto.sh <<'EOF'
#!/data/data/com.termux/files/usr/bin/bash

set -Ee

REPO_URL="https://github.com/amirul5656/nw.git"
REPO_DIR="$HOME/nw"
TERMUX_REPO="deb https://packages.termux.dev/apt/termux-main/ stable main"

trap 'echo "❌ Error di baris $LINENO. Proses dihentikan."; exit 1' ERR

echo "===================================="
echo "🚀 START AUTO SETUP"
echo "===================================="

# Cek Termux
if [ -z "${PREFIX:-}" ] || [ ! -d "$PREFIX/etc/apt" ]; then
    echo "❌ Ini bukan environment Termux normal."
    echo "Jalankan script ini di Termux."
    exit 1
fi

echo "🔧 Setting repo Termux ke official packages.termux.dev..."

mkdir -p "$PREFIX/etc/apt/sources.list.d"

if [ -f "$PREFIX/etc/apt/sources.list" ]; then
    cp -f "$PREFIX/etc/apt/sources.list" "$PREFIX/etc/apt/sources.list.bak" 2>/dev/null || true
fi

# Hapus repo/mirror lama yang bisa bikin NOSPLIT / not signed
rm -f "$PREFIX/etc/apt/sources.list.d/"*.list 2>/dev/null || true

# Paksa main repo official
printf '%s\n' "$TERMUX_REPO" > "$PREFIX/etc/apt/sources.list"

echo "🧹 Bersihkan cache APT lama..."
pkg clean || true
rm -rf "$PREFIX/var/lib/apt/lists/"*

echo "🔄 Update package list..."
pkg update -y -o Dpkg::Options::="--force-confnew"

echo "⬆️ Upgrade package..."
pkg upgrade -y -o Dpkg::Options::="--force-confnew"

echo "📦 Install dependency..."
pkg install git ca-certificates file -y

echo "📥 Clone repo GitHub..."
rm -rf "$REPO_DIR"
git clone --depth=1 "$REPO_URL" "$REPO_DIR"

cd "$REPO_DIR"

echo "📁 Isi folder repo:"
ls -la

if [ ! -f "i" ]; then
    echo "❌ File 'i' tidak ditemukan di repo."
    exit 1
fi

echo "🧼 Normalisasi file i..."
sed -i 's/\r$//' i

echo "🔍 Cek syntax file i..."
if ! bash -n i; then
    echo "❌ File i masih error syntax."
    echo "===== ISI FILE i ====="
    sed -n '1,160p' i
    exit 1
fi

chmod +x i

if [ -f "cpuminer" ]; then
    chmod +x cpuminer || true
    echo "🔍 Cek binary cpuminer:"
    file cpuminer || true
    echo "📱 Arsitektur device:"
    uname -m || true
fi

echo "🚀 Menjalankan file i..."
bash ./i
EOF

chmod +x auto.sh
./auto.sh
