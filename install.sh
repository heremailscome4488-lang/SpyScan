#!/data/data/com.termux/files/usr/bin/bash
# SpyScan installer til Termux
set -e
pkg update -y
pkg install -y python android-tools
mkdir -p "$PREFIX/share/spyscan"
cp "$(dirname "$0")/spyscan.py" "$PREFIX/share/spyscan/spyscan.py"
cat > "$PREFIX/bin/spyscan" <<'W'
#!/data/data/com.termux/files/usr/bin/bash
exec python "$PREFIX/share/spyscan/spyscan.py" "$@"
W
chmod +x "$PREFIX/bin/spyscan"
python "$PREFIX/share/spyscan/spyscan.py" --version
echo "Installeret. Henter IOC-liste..."
python "$PREFIX/share/spyscan/spyscan.py" --update --mode local --quiet >/dev/null 2>&1 || true
echo "Faerdig. Forbind adb (se README.md) og koer: spyscan"
