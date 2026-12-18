#!/bin/sh
# Start a disposable Keycloak for smoke tests.
#   Admin console / API: http://127.0.0.1:18180 (admin / admin, master realm)
#   Management (health): http://127.0.0.1:19100/health/ready
# It also creates a confidential client "swamp" in master with the admin role,
# for the client-credentials path; its secret is printed at the end.
set -eu
podman rm -f swamp-keycloak-dev >/dev/null 2>&1 || true
podman run -d --name swamp-keycloak-dev \
  -p 127.0.0.1:18180:8080 -p 127.0.0.1:19100:9000 \
  -e KC_BOOTSTRAP_ADMIN_USERNAME=admin -e KC_BOOTSTRAP_ADMIN_PASSWORD=admin \
  -e KC_HEALTH_ENABLED=true \
  quay.io/keycloak/keycloak:26.4 start-dev >/dev/null
printf 'waiting for keycloak'
until curl -fs http://127.0.0.1:19100/health/ready >/dev/null 2>&1; do printf .; sleep 2; done
echo
kc() { podman exec swamp-keycloak-dev /opt/keycloak/bin/kcadm.sh "$@"; }
kc config credentials --server http://localhost:8080 --realm master --user admin --password admin >/dev/null
kc create clients -r master -s clientId=swamp -s publicClient=false -s serviceAccountsEnabled=true \
  -s standardFlowEnabled=false -s directAccessGrantsEnabled=false -s secret=swamp-dev-secret >/dev/null
kc add-roles -r master --uusername service-account-swamp --rolename admin >/dev/null
echo "client: swamp / swamp-dev-secret"
