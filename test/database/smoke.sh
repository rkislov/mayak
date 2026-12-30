#!/usr/bin/env bash
# Requires Docker, OpenSSL and Go. All credentials expire with this lab.
set +x
set -euo pipefail
umask 077

repo=$(cd "$(dirname "$0")/../.." && pwd -P)
lab=$(mktemp -d "${TMPDIR:-/tmp}/mayak-db.XXXXXXXXXX")
lab=$(cd "$lab" && pwd -P)
pg_id=
my_id=
cleanup() {
    # Only use IDs returned by our own successful docker runs. In particular,
    # never delete an existing container on a name collision.
    if [[ -n "$my_id" ]]; then docker rm -fv "$my_id" >/dev/null 2>&1 || true; fi
    if [[ -n "$pg_id" ]]; then docker rm -fv "$pg_id" >/dev/null 2>&1 || true; fi
    rm -rf -- "$lab"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
trap 'exit 129' HUP

cd "$lab"
touch views
name=mayak-db-$(openssl rand -hex 8)
mkdir -m 700 pg my
for user in pgroot mysqlroot pgreader pgwriter myreader mywriter; do
    openssl rand -hex 21 > "$user.pass"
done

cat > ca.cnf <<'EOF'
[req]
distinguished_name=dn
x509_extensions=ca
prompt=no
[dn]
CN=Mayak ephemeral database CA
[ca]
basicConstraints=critical,CA:TRUE
keyUsage=critical,keyCertSign,cRLSign
EOF
cat > server.cnf <<'EOF'
subjectAltName=DNS:localhost,IP:127.0.0.1
extendedKeyUsage=serverAuth
basicConstraints=CA:FALSE
EOF
openssl req -x509 -newkey rsa:2048 -nodes -days 2 -config ca.cnf -keyout ca.key -out ca.pem 2>/dev/null
for server in pg my gateway; do
    openssl req -new -newkey rsa:2048 -nodes -subj /CN=localhost -out "$server.csr" -keyout "$server.key" 2>/dev/null
    openssl x509 -req -in "$server.csr" -CA ca.pem -CAkey ca.key -CAcreateserial \
        -out "$server.pem" -days 1 -extfile server.cnf
done

# Give each container only its own bootstrap files, never the CA signing key
# or the credentials used for the other database or the portal.
for server in pg my; do
    cp "$server.key" "$server/server.key"
    cp "$server.pem" "$server/server.pem"
    cp ca.pem "$server/"
done
cp pgroot.pass pg/root.pass
cp mysqlroot.pass my/root.pass
printf '127.0.0.1:5432:lab:analyst:%s\n' "$(cat pgreader.pass)" > pg/reader.pgpass
printf '[client]\nuser=analyst\npassword=%s\n' "$(cat myreader.pass)" > my/reader.cnf

cat > pg/setup.sql <<EOF
CREATE TABLE public.items (id integer PRIMARY KEY, name varchar(100));
INSERT INTO public.items VALUES (1,'Маяк'),(2,'Фьорд'),(3,NULL);
CREATE TABLE public.hidden_data (n integer);
CREATE VIEW public.items_view AS SELECT id,name FROM public.items WHERE id=1;
CREATE MATERIALIZED VIEW public.items_materialized AS SELECT id,name FROM public.items WHERE id=1;
CREATE VIEW public.hidden_view AS SELECT n FROM public.hidden_data;
CREATE MATERIALIZED VIEW public.hidden_materialized AS SELECT n FROM public.hidden_data;
REVOKE ALL ON SCHEMA public FROM PUBLIC;
CREATE USER analyst PASSWORD '$(cat pgreader.pass)';
CREATE USER editor PASSWORD '$(cat pgwriter.pass)';
GRANT USAGE ON SCHEMA public TO analyst,editor;
GRANT SELECT ON public.items TO analyst;
GRANT SELECT ON public.items_view,public.items_materialized TO analyst,editor;
GRANT SELECT,INSERT,UPDATE,DELETE ON public.items TO editor;
EOF
cat > my/setup.sql <<EOF
USE lab;
SET NAMES utf8mb4;
CREATE TABLE items (id integer PRIMARY KEY, name varchar(100)) ENGINE=InnoDB;
INSERT INTO items VALUES (1,'Маяк'),(2,'Фьорд'),(3,NULL);
CREATE TABLE hidden_data (n integer);
CREATE VIEW items_view AS SELECT id,name FROM items WHERE id=1;
CREATE VIEW hidden_view AS SELECT n FROM hidden_data;
CREATE USER 'analyst'@'%' IDENTIFIED BY '$(cat myreader.pass)' REQUIRE SSL;
CREATE USER 'editor'@'%' IDENTIFIED BY '$(cat mywriter.pass)' REQUIRE SSL;
GRANT SELECT ON lab.items TO 'analyst'@'%';
GRANT SELECT ON lab.items_view TO 'analyst'@'%', 'editor'@'%';
GRANT SELECT,INSERT,UPDATE,DELETE ON lab.items TO 'editor'@'%';
EOF

# The entrypoints drop privileges. Install private copies with the database
# UID inside the container before starting them, leaving host ownership intact.
pg_id=$(docker run -d --rm --name "$name-pg" -p 127.0.0.1::5432 \
    -v "$lab/pg:/lab:ro" -e POSTGRES_DB=lab -e POSTGRES_PASSWORD_FILE=/var/lib/postgresql/root.pass \
    --entrypoint sh postgres:17-bookworm -ec '
        cp /lab/server.* /lab/root.pass /var/lib/postgresql/
        cp /lab/setup.sql /docker-entrypoint-initdb.d/
        chown postgres /var/lib/postgresql/server.* /var/lib/postgresql/root.pass /docker-entrypoint-initdb.d/setup.sql
        chmod 600 /var/lib/postgresql/server.key /var/lib/postgresql/root.pass /docker-entrypoint-initdb.d/setup.sql
        exec docker-entrypoint.sh postgres -c ssl=on -c ssl_cert_file=/var/lib/postgresql/server.pem \
            -c ssl_key_file=/var/lib/postgresql/server.key -c log_min_error_statement=panic
    ')
my_id=$(docker run -d --rm --name "$name-my" -p 127.0.0.1::3306 \
    -v "$lab/my:/lab:ro" -e MYSQL_DATABASE=lab -e MYSQL_ROOT_PASSWORD_FILE=/tmp/root.pass \
    --entrypoint bash mysql:8.4 -ec '
        cp /lab/server.* /lab/root.pass /lab/ca.pem /tmp/
        cp /lab/setup.sql /docker-entrypoint-initdb.d/
        chown mysql /tmp/server.* /tmp/ca.pem /tmp/root.pass /docker-entrypoint-initdb.d/setup.sql
        chmod 600 /tmp/server.key /tmp/root.pass /docker-entrypoint-initdb.d/setup.sql
        exec docker-entrypoint.sh mysqld --require-secure-transport=ON --ssl-ca=/tmp/ca.pem \
            --ssl-cert=/tmp/server.pem --ssl-key=/tmp/server.key
    ')
docker port "$pg_id" 5432/tcp > pg.endpoint
docker port "$my_id" 3306/tcp > my.endpoint

postgres_ready() {
    [[ $(docker exec -e PGSSLMODE=verify-full -e PGSSLROOTCERT=/lab/ca.pem -e PGPASSFILE=/lab/reader.pgpass \
        -e PGCONNECT_TIMEOUT=2 "$pg_id" psql -X -w -h 127.0.0.1 -U analyst -d lab -At \
        -c 'SELECT COUNT(*) FROM public.items' 2>/dev/null) == 3 ]]
}
mysql_ready() {
    [[ $(docker exec "$my_id" mysql --defaults-extra-file=/lab/reader.cnf --protocol=tcp --connect-timeout=2 \
        --host=127.0.0.1 --ssl-mode=VERIFY_IDENTITY --ssl-ca=/lab/ca.pem --batch --skip-column-names \
        -e 'SELECT COUNT(*) FROM lab.items' 2>/dev/null) == 3 ]]
}
for engine in postgres mysql; do
    printf 'Waiting for %s TLS and sample data...\n' "$engine"
    deadline=$((SECONDS + 120))
    until "${engine}_ready"; do
        if (( SECONDS >= deadline )); then
            printf 'Database readiness failed for %s\n' "$engine" >&2
            exit 1
        fi
        sleep 1
    done
done

cd "$repo"
unset PGSERVICE
MAYAK_DB_TEST_DIR="$lab" go test -count=1 -p 1 -run 'TestDBTarget|TestDBPortal' ./internal/dbgate ./web
