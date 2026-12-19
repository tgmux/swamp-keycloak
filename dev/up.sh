#!/bin/sh
# Start a disposable Keycloak, and an OpenLDAP beside it, for smoke tests.
#   Admin console / API: http://127.0.0.1:18180 (admin / admin, master realm)
#   Management (health): http://127.0.0.1:19100/health/ready
# It also creates a confidential client "swamp" in master with the admin role,
# for the client-credentials path; its secret is printed at the end.
#
# The directory (dc=example,dc=org) is reachable from Keycloak as
# ldap://swamp-ldap-dev:389 and from the host as ldap://127.0.0.1:10389.
# Bind as cn=admin,dc=example,dc=org with password "dev-ldap-secret". It holds users
# alice, bob and carol (password "password") under ou=people, and group
# engineers (alice, bob) under ou=groups. Set NO_LDAP=1 to skip it.
set -eu
NET=swamp-keycloak-dev
podman rm -f swamp-keycloak-dev swamp-ldap-dev >/dev/null 2>&1 || true
podman network exists $NET || podman network create $NET >/dev/null
podman run -d --name swamp-keycloak-dev --network $NET \
  -p 127.0.0.1:18180:8080 -p 127.0.0.1:19100:9000 \
  -e KC_BOOTSTRAP_ADMIN_USERNAME=admin -e KC_BOOTSTRAP_ADMIN_PASSWORD=admin \
  -e KC_HEALTH_ENABLED=true \
  quay.io/keycloak/keycloak:26.4 start-dev >/dev/null
if [ -z "${NO_LDAP:-}" ]; then
  podman run -d --name swamp-ldap-dev --network $NET -p 127.0.0.1:10389:389 \
    -e LDAP_ORGANISATION=Example -e LDAP_DOMAIN=example.org -e LDAP_ADMIN_PASSWORD=dev-ldap-secret \
    -e LDAP_TLS=false docker.io/osixia/openldap:1.5.0 >/dev/null
fi
printf 'waiting for keycloak'
until curl -fs http://127.0.0.1:19100/health/ready >/dev/null 2>&1; do printf .; sleep 2; done
echo
kc() { podman exec swamp-keycloak-dev /opt/keycloak/bin/kcadm.sh "$@"; }
kc config credentials --server http://localhost:8080 --realm master --user admin --password admin >/dev/null
kc create clients -r master -s clientId=swamp -s publicClient=false -s serviceAccountsEnabled=true \
  -s standardFlowEnabled=false -s directAccessGrantsEnabled=false -s secret=swamp-dev-secret >/dev/null
kc add-roles -r master --uusername service-account-swamp --rolename admin >/dev/null
echo "client: swamp / swamp-dev-secret"
if [ -z "${NO_LDAP:-}" ]; then
  until podman exec swamp-ldap-dev ldapsearch -x -H ldap://localhost -b dc=example,dc=org \
    -D cn=admin,dc=example,dc=org -w dev-ldap-secret -s base >/dev/null 2>&1; do sleep 1; done
  podman exec -i swamp-ldap-dev ldapadd -x -H ldap://localhost -D cn=admin,dc=example,dc=org -w dev-ldap-secret >/dev/null <<'EOF'
dn: ou=people,dc=example,dc=org
objectClass: organizationalUnit
ou: people

dn: ou=groups,dc=example,dc=org
objectClass: organizationalUnit
ou: groups

dn: uid=alice,ou=people,dc=example,dc=org
objectClass: inetOrgPerson
uid: alice
cn: Alice Liddell
sn: Liddell
givenName: Alice
mail: alice@example.org
userPassword: password

dn: uid=bob,ou=people,dc=example,dc=org
objectClass: inetOrgPerson
uid: bob
cn: Bob Builder
sn: Builder
givenName: Bob
mail: bob@example.org
userPassword: password

dn: uid=carol,ou=people,dc=example,dc=org
objectClass: inetOrgPerson
uid: carol
cn: Carol Danvers
sn: Danvers
givenName: Carol
mail: carol@example.org
userPassword: password

dn: cn=engineers,ou=groups,dc=example,dc=org
objectClass: groupOfNames
cn: engineers
member: uid=alice,ou=people,dc=example,dc=org
member: uid=bob,ou=people,dc=example,dc=org
EOF
  echo "ldap: ldap://swamp-ldap-dev:389 (from keycloak), cn=admin,dc=example,dc=org / dev-ldap-secret"
fi
