#!/bin/bash
# Run only in the isolated lab container. No host credentials or VM images.
set -euo pipefail
umask 077
lab=$(mktemp -d)
export GOCACHE=$(go env GOCACHE)
export HOME=$lab DISPLAY=:91
go build -tags desktop -o "$lab/view" ./cmd/mayak-view
go test -c -o "$lab/check" ./test/desktop
src=$PWD
cd "$lab"
trap 'jobs -pr | xargs -r kill 2>/dev/null || true' EXIT

openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj /CN=MayakTestCA \
  -keyout ca.key -out ca-cert.pem 2>/dev/null
openssl req -new -newkey rsa:2048 -nodes -subj /CN=localhost \
  -keyout server-key.pem -out server.csr 2>/dev/null
openssl x509 -req -in server.csr -CA ca-cert.pem -CAkey ca.key -CAcreateserial \
  -extfile <(echo 'subjectAltName=DNS:localhost,IP:127.0.0.1') -days 1 -out server-cert.pem
openssl rand -hex 18 > viewer
openssl rand -hex 18 > operator
printf 'lab-ticket' > ticket
printf 'lab-ticket\n' > spice.pass
printf 'MayakDemo123\n' > rdp.pass
cat viewer operator >> spice.pass
cat viewer operator >> rdp.pass
printf 'invalid\n' > invalid.pass
cat viewer operator >> invalid.pass

Xvfb :91 -screen 0 1024x768x24 -nolisten tcp >x.log 2>&1 &
sleep 1
xclock -update 1 -geometry 300x300+50+50 >clock.log 2>&1 &
stdbuf -oL xev -geometry 400x320+380+265 -event keyboard -event mouse >xev.log 2>&1 &
mkdir -p .config/freerdp/shadow
cp server-cert.pem .config/freerdp/shadow/shadow.crt
cp server-key.pem .config/freerdp/shadow/shadow.key
winpr-hash3 -u demo -p MayakDemo123 -f sam > sam
freerdp-shadow-cli3 /port:13389 /sec:nla /sam-file:"$lab/sam" +auth >shadow.log 2>&1 &
rdp_pid=$!
sleep 2
for profile in spice absolute rdp; do
  protocol=$profile
  target=localhost:15901
  flags=()
  if [[ $profile == rdp ]]; then
    target=127.0.0.1:13389
  else
    protocol=spice
    devices=()
    if [[ $profile == absolute ]]; then
      devices=(-device qemu-xhci -device usb-tablet -qmp unix:tablet.qmp,server=on,wait=off)
      flags=(-spice-mouse absolute)
    fi
    # A diskless virtual machine draws its own firmware screen.
    qemu-system-x86_64 "${devices[@]}" -nodefaults -machine pc,accel=tcg -m 128 -vga std -display none -nic none \
     -trace "enable=input_event_*,file=events.log" -object secret,id=ticket,file=ticket \
     -spice addr=127.0.0.1,tls-port=15901,x509-dir=.,password-secret=ticket,tls-channel=main,tls-channel=display,tls-channel=inputs \
     >qemu.log 2>&1 &
    spice_pid=$!
    sleep 2
    if [[ $profile == absolute ]]; then python3 "$src/test/desktop/tablet.py" absolute; fi
  fi
  args=(-control "${flags[@]}" -cert server-cert.pem -key server-key.pem -user demo "$protocol" "$target")
  if [[ $profile == spice ]]; then
    if timeout 12 ./view -spice-mouse absolute -ca ca-cert.pem "${args[@]}" < spice.pass >no-tablet.log 2>&1; then
      echo "Unexpected absolute mode with PS/2 only"; exit 1
    fi
    grep -q 'requested mouse mode unavailable' no-tablet.log
  fi
  for reject in invalid untrusted; do
    ca=ca-cert.pem
    pass=invalid.pass
    if [[ $reject == untrusted ]]; then
      ca=untrusted.pem
      pass="$protocol.pass"
      openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj /CN=Other \
        -keyout other.key -out untrusted.pem 2>/dev/null
    fi
    if timeout 12 ./view -ca "$ca" "${args[@]}" < "$pass" > "$reject.log" 2>&1; then
      echo "Unexpected success: $reject"; exit 1
    else
      status=$?
      if [[ $status != 1 ]] || grep -q 'Первый кадр' "$reject.log"; then cat "$reject.log"; exit 1; fi
    fi
  done
  ./view -ca ca-cert.pem "${args[@]}" < "$protocol.pass" >view.log 2>&1 &
  pid=$!
  for _ in {1..100}; do
    grep -q 'Первый кадр' view.log && break
    if ! kill -0 "$pid" 2>/dev/null; then break; fi
    sleep .1
  done
  if ! grep -q 'Первый кадр' view.log; then cat view.log qemu.log shadow.log; exit 1; fi
  MAYAK_DESKTOP_LAB=1 ./check -test.v
  if [[ $profile == absolute ]]; then grep -q 'SPICE mouse: absolute' view.log; fi
  python3 "$src/test/desktop/browser.py" "$profile"
  case $profile in
    rdp) kill "$rdp_pid" ;;
    spice) kill "$spice_pid" ;;
    absolute) python3 "$src/test/desktop/tablet.py" relative ;;
  esac
  for _ in {1..50}; do
    if ! kill -0 "$pid" 2>/dev/null; then break; fi
    sleep .1
  done
  if kill -0 "$pid" 2>/dev/null; then echo "Viewer survived target disconnect"; exit 1; fi
  wait "$pid" || true
  if [[ $profile == absolute ]]; then
    grep -q 'requested mouse mode unavailable or lost' view.log
    kill "$spice_pid"
  fi
  if [[ $protocol == spice ]]; then wait "$spice_pid" || true; fi
  echo "$profile OK"
done
