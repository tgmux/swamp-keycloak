#!/bin/sh
podman rm -f swamp-keycloak-dev swamp-ldap-dev
podman network rm swamp-keycloak-dev >/dev/null 2>&1 || true
