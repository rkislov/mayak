FROM golang:1.25-trixie
RUN apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
    libkrb5-dev krb5-user libnss3-tools freerdp3-dev libspice-client-glib-2.0-dev freerdp3-shadow-x11 xvfb x11-apps \
    qemu-system-x86 qemu-system-modules-spice seabios openssl winpr3-utils chromium-driver python3 x11-utils \
    curl freerdp3-x11
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
CMD ["bash","test/desktop/smoke.sh"]
