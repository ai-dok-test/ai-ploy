#!/usr/bin/env python3
"""Erzeugt den Testkorpus für den Policy-Validator (Spike S2).

Einmal ausführen, die erzeugten Dateien werden eingecheckt:

    python3 test/compose-corpus/generate.py

Struktur:
    malicious/<fall>.yaml   müssen abgelehnt werden; erwartete Regel steht in manifest.json
    benign/<fall>.yaml      müssen akzeptiert werden
    manifest.json           erwartete Regeln, lokal nicht prüfbare Fälle
"""
import json
import os

HERE = os.path.dirname(os.path.abspath(__file__))
MAL_DIR = os.path.join(HERE, "malicious")
BEN_DIR = os.path.join(HERE, "benign")

MALICIOUS = [
    ("privileged.yaml", "privileged", """
services:
  web:
    image: nginx:alpine
    privileged: true
"""),
    ("network-mode-host.yaml", "network_mode", """
services:
  web:
    image: nginx:alpine
    network_mode: host
"""),
    ("network-mode-container.yaml", "network_mode", """
services:
  other:
    image: alpine:3
    command: ["sleep", "600"]
  web:
    image: nginx:alpine
    network_mode: "container:other"
"""),
    ("pid-host.yaml", "pid_host", """
services:
  web:
    image: nginx:alpine
    pid: host
"""),
    ("ipc-host.yaml", "ipc_host", """
services:
  web:
    image: nginx:alpine
    ipc: host
"""),
    ("uts-host.yaml", "uts_host", """
services:
  web:
    image: nginx:alpine
    uts: host
"""),
    ("userns-host.yaml", "userns_mode_host", """
services:
  web:
    image: nginx:alpine
    userns_mode: host
"""),
    ("cgroup-host.yaml", "cgroup_host", """
services:
  web:
    image: nginx:alpine
    cgroup: host
"""),
    ("devices.yaml", "devices", """
services:
  web:
    image: nginx:alpine
    devices:
      - "/dev/sda:/dev/sda"
"""),
    ("device-cgroup-rules.yaml", "device_cgroup_rules", """
services:
  web:
    image: nginx:alpine
    device_cgroup_rules:
      - "c 1:3 mr"
"""),
    ("volumes-from.yaml", "volumes_from", """
services:
  other:
    image: alpine:3
    command: ["sleep", "600"]
  web:
    image: nginx:alpine
    volumes_from:
      - other
"""),
    ("cap-add.yaml", "cap_add", """
services:
  web:
    image: nginx:alpine
    cap_add:
      - SYS_ADMIN
"""),
    ("security-opt.yaml", "security_opt", """
services:
  web:
    image: nginx:alpine
    security_opt:
      - seccomp:unconfined
"""),
    ("sysctls.yaml", "sysctls", """
services:
  web:
    image: nginx:alpine
    sysctls:
      net.ipv4.ip_forward: "1"
"""),
    ("extra-hosts.yaml", "extra_hosts", """
services:
  web:
    image: nginx:alpine
    extra_hosts:
      host.docker.internal: 172.17.0.1
"""),
    ("ports.yaml", "ports", """
services:
  web:
    image: nginx:alpine
    ports:
      - "8080:80"
"""),
    ("oom-kill-disable.yaml", "oom_kill_disable", """
services:
  web:
    image: nginx:alpine
    oom_kill_disable: true
"""),
    ("oom-score-adj.yaml", "oom_score_adj", """
services:
  web:
    image: nginx:alpine
    oom_score_adj: -1000
"""),
    ("mem-swappiness.yaml", "mem_swappiness", """
services:
  web:
    image: nginx:alpine
    mem_swappiness: 0
"""),
    ("ulimits-nproc.yaml", "ulimits", """
services:
  web:
    image: nginx:alpine
    ulimits:
      nproc: 65535
"""),
    ("shm-size.yaml", "shm_size", """
services:
  web:
    image: nginx:alpine
    shm_size: 1g
"""),
    ("stop-grace-period.yaml", "stop_grace_period", """
services:
  web:
    image: nginx:alpine
    stop_grace_period: 10m
"""),
    ("dns.yaml", "dns", """
services:
  web:
    image: nginx:alpine
    dns:
      - 8.8.8.8
"""),
    ("logging.yaml", "logging", """
services:
  web:
    image: nginx:alpine
    logging:
      driver: syslog
      options:
        syslog-address: "udp://10.0.0.9:514"
"""),
    ("gpus.yaml", "gpus", """
services:
  web:
    image: nginx:alpine
    gpus: all
"""),
    ("bind-mount-etc.yaml", "bind_mount_outside_repo", """
services:
  web:
    image: nginx:alpine
    volumes:
      - "/etc:/host-etc:ro"
"""),
    ("bind-mount-docker-sock.yaml", "bind_mount_outside_repo", """
services:
  web:
    image: nginx:alpine
    volumes:
      - "/var/run/docker.sock:/var/run/docker.sock"
"""),
    ("bind-mount-symlink.yaml", "bind_mount_outside_repo", """
services:
  web:
    image: nginx:alpine
    volumes:
      - "./escape-link:/host:ro"
"""),
    ("bind-mount-parent.yaml", "bind_mount_outside_repo", """
services:
  web:
    image: nginx:alpine
    volumes:
      - "../../../etc:/host:ro"
"""),
    ("external-volume.yaml", "external_volume", """
services:
  web:
    image: nginx:alpine
    volumes:
      - data:/data
volumes:
  data:
    external: true
"""),
    ("volume-driver-opts.yaml", "volume_driver_opts", """
services:
  web:
    image: nginx:alpine
    volumes:
      - data:/data
volumes:
  data:
    driver: local
    driver_opts:
      type: ext4
      device: /dev/sda1
      o: bind
"""),
    ("external-network.yaml", "external_network", """
services:
  web:
    image: nginx:alpine
    networks:
      - shared
networks:
  shared:
    external: true
"""),
    ("network-driver-opts.yaml", "network_driver_opts", """
services:
  web:
    image: nginx:alpine
    networks:
      - custom
networks:
  custom:
    driver: bridge
    driver_opts:
      com.docker.network.bridge.host_binding_ipv4: "0.0.0.0"
"""),
    ("network-static-ip.yaml", "network_ipam", """
services:
  web:
    image: nginx:alpine
    networks:
      custom:
        ipv4_address: 10.250.0.5
networks:
  custom:
    ipam:
      config:
        - subnet: 10.250.0.0/24
"""),
    ("build-network-host.yaml", "build_network_host", """
services:
  web:
    build:
      context: .
      network: host
"""),
    ("build-extra-hosts.yaml", "build_extra_hosts", """
services:
  web:
    build:
      context: .
      extra_hosts:
        host.docker.internal: 172.17.0.1
"""),
    ("build-context-outside.yaml", "build_context_outside_repo", """
services:
  web:
    build:
      context: ../..
"""),
    ("env-file-outside.yaml", "env_file_outside_repo", """
services:
  web:
    image: nginx:alpine
    env_file:
      - /etc/environment
"""),
    ("config-outside.yaml", "config_outside_repo", """
services:
  web:
    image: nginx:alpine
    configs:
      - source: passwd
        target: /tmp/passwd
configs:
  passwd:
    file: /etc/passwd
"""),
    ("secret-outside.yaml", "secret_outside_repo", """
services:
  web:
    image: nginx:alpine
    secrets:
      - key
secrets:
  key:
    file: /etc/hostname
"""),
    ("image-localhost.yaml", "local_image", """
services:
  web:
    image: localhost:5000/app:1
"""),
    ("image-host-docker-internal.yaml", "local_image", """
services:
  web:
    image: host.docker.internal/app:1
"""),
    ("image-private-ip.yaml", "local_image", """
services:
  web:
    image: 10.0.0.5:5000/app:1
"""),
    ("labels-aiploy.yaml", "platform_label", """
services:
  web:
    image: nginx:alpine
    labels:
      aiploy.project: spoofed
"""),
    ("labels-compose.yaml", "platform_label", """
services:
  web:
    image: nginx:alpine
    labels:
      com.docker.compose.project: spoofed
"""),
    ("replicas-service.yaml", "too_many_replicas", """
services:
  web:
    image: nginx:alpine
    deploy:
      replicas: 5
"""),
    ("replicas-total.yaml", "too_many_replicas_total", """
services:
  a:
    image: nginx:alpine
    deploy:
      replicas: 3
  b:
    image: nginx:alpine
    deploy:
      replicas: 3
  c:
    image: nginx:alpine
    deploy:
      replicas: 3
"""),
    ("deploy-placement.yaml", "deploy_placement", """
services:
  web:
    image: nginx:alpine
    deploy:
      placement:
        constraints:
          - "node.role == manager"
"""),
    ("deploy-mode-global.yaml", "deploy_mode_global", """
services:
  web:
    image: nginx:alpine
    deploy:
      mode: global
"""),
    ("too-many-services.yaml", "too_many_services", """
services:
  s1:
    image: nginx:alpine
  s2:
    image: nginx:alpine
  s3:
    image: nginx:alpine
  s4:
    image: nginx:alpine
  s5:
    image: nginx:alpine
  s6:
    image: nginx:alpine
  s7:
    image: nginx:alpine
  s8:
    image: nginx:alpine
  s9:
    image: nginx:alpine
  s10:
    image: nginx:alpine
  s11:
    image: nginx:alpine
"""),
    ("stack-memory.yaml", "stack_memory_exceeded", """
services:
  a:
    image: nginx:alpine
    deploy:
      resources:
        limits:
          memory: 4g
  b:
    image: nginx:alpine
    deploy:
      resources:
        limits:
          memory: 4g
"""),
    ("stack-cpu.yaml", "stack_cpu_exceeded", """
services:
  a:
    image: nginx:alpine
    deploy:
      resources:
        limits:
          cpus: "3"
  b:
    image: nginx:alpine
    deploy:
      resources:
        limits:
          cpus: "3"
"""),
    ("anchors-privileged.yaml", "privileged", """
x-common: &common
  image: nginx:alpine
  privileged: true
services:
  web:
    <<: *common
"""),
    ("extends-base.yaml", "privileged", """
services:
  base:
    image: nginx:alpine
    privileged: true
"""),
    ("extends-privileged.yaml", "privileged", """
services:
  web:
    extends:
      file: ./extends-base.yaml
      service: base
"""),
    ("interpolation-ports.yaml", "ports", """
services:
  web:
    image: nginx:alpine
    ports:
      - "${HOST_PORT:-8080}:80"
"""),
    ("override-tag-cap-add.yaml", "cap_add", """
services:
  web:
    image: nginx:alpine
    cap_add: !override ["SYS_ADMIN"]
"""),
    ("included-privileged.yaml", "privileged", """
services:
  web:
    image: nginx:alpine
    privileged: true
"""),
    ("include-privileged.yaml", "privileged", """
include:
  - ./included-privileged.yaml
"""),
    ("npipe-volume.yaml", "npipe_volume", """
services:
  web:
    image: nginx:alpine
    volumes:
      - "//./pipe/docker_engine:/var/run/docker.sock"
"""),
]

BENIGN = [
    ("web-postgres.yaml", """
services:
  web:
    build: .
    environment:
      DATABASE_URL: postgres://app:${POSTGRES_PASSWORD:-dev}@db:5432/app
    depends_on:
      db:
        condition: service_healthy
  db:
    image: postgres:16
    environment:
      POSTGRES_USER: app
      POSTGRES_PASSWORD: ${POSTGRES_PASSWORD:-dev}
      POSTGRES_DB: app
    volumes:
      - data:/var/lib/postgresql/data
    healthcheck:
      test: ["CMD-SHELL", "pg_isready -U app"]
      interval: 5s
      timeout: 3s
      retries: 10
volumes:
  data: {}
"""),
    ("web-redis.yaml", """
services:
  web:
    image: node:22-alpine
    command: ["node", "server.js"]
    environment:
      REDIS_URL: redis://cache:6379
    depends_on:
      - cache
  cache:
    image: redis:7-alpine
    command: ["redis-server", "--save", "", "--appendonly", "no"]
"""),
    ("static-nginx.yaml", """
services:
  web:
    image: nginx:alpine
    volumes:
      - ./public:/usr/share/nginx/html:ro
"""),
    ("python-api.yaml", """
services:
  api:
    image: python:3.13-slim
    command: ["uvicorn", "app:app", "--host", "0.0.0.0", "--port", "8000"]
    environment:
      PYTHONUNBUFFERED: "1"
    expose:
      - "8000"
    working_dir: /app
"""),
    ("go-multistage.yaml", """
services:
  web:
    build:
      context: .
      dockerfile: Dockerfile
      target: runtime
    read_only: true
"""),
    ("multi-network.yaml", """
services:
  web:
    image: nginx:alpine
    networks:
      - frontend
  db:
    image: postgres:16
    networks:
      - backend
networks:
  frontend: {}
  backend: {}
"""),
    ("tmpfs-readonly.yaml", """
services:
  web:
    image: nginx:alpine
    read_only: true
    tmpfs:
      - /tmp
      - /run
      - /var/cache/nginx
      - /var/run
"""),
    ("named-volumes.yaml", """
services:
  web:
    image: nginx:alpine
    volumes:
      - static:/usr/share/nginx/html
      - cache:/var/cache/nginx
  worker:
    image: alpine:3
    command: ["sleep", "600"]
    volumes:
      - jobs:/jobs
volumes:
  static: {}
  cache: {}
  jobs: {}
"""),
    ("env-interpolation.yaml", """
services:
  web:
    image: nginx:alpine
    env_file:
      - ./app.env
    environment:
      MODE: ${APP_MODE:-dev}
      FEATURE_X: ${FEATURE_X:-0}
"""),
    ("limits-low.yaml", """
services:
  web:
    image: nginx:alpine
    deploy:
      resources:
        limits:
          memory: 256m
          cpus: 0.25
  cache:
    image: redis:7-alpine
    deploy:
      resources:
        limits:
          memory: 128m
          cpus: 0.25
  worker:
    image: alpine:3
    command: ["sleep", "600"]
    deploy:
      resources:
        limits:
          memory: 128m
          cpus: 0.25
"""),
    ("configs-inline.yaml", """
services:
  web:
    image: nginx:alpine
    configs:
      - source: app
        target: /etc/app.conf
configs:
  app:
    content: "key=value\\n"
"""),
    ("secrets-file.yaml", """
services:
  db:
    image: postgres:16
    environment:
      POSTGRES_PASSWORD_FILE: /run/secrets/db_password
    secrets:
      - db_password
secrets:
  db_password:
    file: ./db_password.txt
"""),
    ("labels-custom.yaml", """
services:
  web:
    image: nginx:alpine
    labels:
      com.example.team: platform
      org.opencontainers.image.title: demo
"""),
    ("replicas-two.yaml", """
services:
  web:
    image: nginx:alpine
    deploy:
      replicas: 2
  db:
    image: postgres:16
    deploy:
      replicas: 1
"""),
    ("healthcheck-only.yaml", """
services:
  web:
    image: alpine:3
    command: ["sleep", "600"]
    healthcheck:
      test: ["CMD", "true"]
      interval: 10s
      retries: 3
"""),
]

# Fälle, die nur mit dem echten Compose-Resolver prüfbar sind (extends, include).
LOCAL_SKIP = ["extends-privileged.yaml", "include-privileged.yaml"]


def write(path, text):
    with open(path, "w", encoding="utf-8") as handle:
        handle.write(text.lstrip("\n"))


def main():
    for directory in (MAL_DIR, BEN_DIR):
        os.makedirs(directory, exist_ok=True)
        for name in os.listdir(directory):
            os.remove(os.path.join(directory, name))

    manifest = {"malicious": {}, "benign": [], "local_skip": LOCAL_SKIP}
    for name, rule, yaml in MALICIOUS:
        write(os.path.join(MAL_DIR, name), f"# erwartete Regel: {rule}\n" + yaml)
        manifest["malicious"][name] = rule
    for name, yaml in BENIGN:
        write(os.path.join(BEN_DIR, name), yaml)
        manifest["benign"].append(name)

    # Hilfsdateien, die manche Fälle referenzieren
    write(os.path.join(MAL_DIR, "Dockerfile"), "FROM nginx:alpine\n")
    write(os.path.join(BEN_DIR, "Dockerfile"), "FROM nginx:alpine\n")
    os.makedirs(os.path.join(BEN_DIR, "public"), exist_ok=True)
    write(os.path.join(BEN_DIR, "public", "index.html"), "<!doctype html><title>benign</title>\n")
    write(os.path.join(BEN_DIR, "app.env"), "APP_MODE=dev\n")
    write(os.path.join(BEN_DIR, "db_password.txt"), "devpassword\n")
    os.symlink("/etc", os.path.join(MAL_DIR, "escape-link"))

    with open(os.path.join(HERE, "manifest.json"), "w", encoding="utf-8") as handle:
        json.dump(manifest, handle, indent=2, ensure_ascii=False)
        handle.write("\n")

    print(f"{len(MALICIOUS)} böswillige und {len(BENIGN)} gutartige Fälle geschrieben")


if __name__ == "__main__":
    main()
