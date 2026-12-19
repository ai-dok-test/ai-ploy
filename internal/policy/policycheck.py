#!/usr/bin/env python3
"""Policy-Validator (Spike S2).

Liest eine aufgelöste Compose-Konfiguration als JSON (Ausgabe von
`docker compose config --format json`) und meldet Verstöße gegen die Policy
aus docs/spec/04-deployments.md.

Aufruf:   policycheck.py [--repo-root DIR] [DATEI.json | -]
Ausgabe:  {"violations": [{"service": ..., "rule": ..., "value": ...}, ...]}
Exit-Code: 0 = keine Verstöße, 1 = Verstöße, 2 = Lesefehler

Regel-IDs sind stabil und werden im Testkorpus (test/compose-corpus/manifest.json)
referenziert. Der Validator ist bewusst klein und ohne Abhängigkeiten; die
Produktversion in Go übernimmt dieselben Regeln.
"""
import argparse
import ipaddress
import json
import os
import re
import sys

DEFAULT_MEM = 1 << 30
MAX_MEM_SERVICE = 4 << 30
MAX_MEM_STACK = 6 << 30
DEFAULT_CPUS = 1.0
MAX_CPUS_SERVICE = 4.0
MAX_CPUS_STACK = 4.0
MAX_SERVICES = 10
MAX_REPLICAS_SERVICE = 3
MAX_REPLICAS_STACK = 6
MAX_SHM = 256 << 20
MAX_GRACE_SECONDS = 60

_SIZE_UNITS = {"kb": 1 << 10, "k": 1 << 10, "mb": 1 << 20, "m": 1 << 20, "gb": 1 << 30, "g": 1 << 30, "b": 1}
_DURATION = re.compile(r"(\d+(?:\.\d+)?)\s*(ms|h|m|s)")
_DURATION_UNITS = {"ms": 0.001, "s": 1.0, "m": 60.0, "h": 3600.0}


def parse_size(value):
    if value is None:
        return None
    if isinstance(value, (int, float)):
        return float(value)
    text = str(value).strip().lower()
    for suffix in sorted(_SIZE_UNITS, key=len, reverse=True):
        if text.endswith(suffix):
            try:
                return float(text[: -len(suffix)]) * _SIZE_UNITS[suffix]
            except ValueError:
                return None
    try:
        return float(text)
    except ValueError:
        return None


def parse_cpus(value):
    if value is None:
        return None
    try:
        return float(value)
    except (TypeError, ValueError):
        return None


def parse_duration(value):
    if value is None:
        return None
    if isinstance(value, (int, float)):
        return float(value)
    total, found = 0.0, False
    for number, unit in _DURATION.findall(str(value)):
        found = True
        total += float(number) * _DURATION_UNITS[unit]
    return total if found else None


def as_list(value):
    if value is None:
        return []
    if isinstance(value, list):
        return value
    if isinstance(value, dict):
        return [value]
    return [value]


def as_pairs(value):
    """Labels und Umgebungsvariablen können als Objekt oder als Liste von "k=v" vorliegen."""
    if isinstance(value, dict):
        return list(value.items())
    pairs = []
    for item in value or []:
        if isinstance(item, str):
            key, _, val = item.partition("=")
            pairs.append((key, val))
    return pairs


def within_repo(path, root):
    """Pfad liegt im Repository-Verzeichnis, auch nach Auflösung von Symlinks."""
    if path is None:
        return False
    if root is None:
        return not os.path.isabs(path)
    candidate = path if os.path.isabs(path) else os.path.join(root, path)
    real_root = os.path.realpath(root)
    real = os.path.realpath(candidate)
    return real == real_root or real.startswith(real_root + os.sep)


def is_local_image(image):
    if not isinstance(image, str) or not image:
        return False
    if "host.docker.internal" in image.lower():
        return True
    if "/" not in image:
        return False
    first = image.split("/", 1)[0]
    if "." not in first and ":" not in first and first != "localhost":
        return False
    if first.startswith("["):
        host = first[1:].split("]", 1)[0]
    else:
        host = first.split(":", 1)[0]
    if host == "localhost":
        return True
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        return False
    return address.is_private or address.is_loopback or address.is_link_local or address.is_unspecified


def validate(cfg, repo_root=None):
    violations = []

    def add(service, rule, value=None):
        violations.append({"service": service, "rule": rule, "value": value})

    services = cfg.get("services")
    if not isinstance(services, dict):
        add("-", "invalid_config", "services")
        return violations
    if len(services) > MAX_SERVICES:
        add("-", "too_many_services", len(services))

    top_configs = set((cfg.get("configs") or {}).keys())
    top_secrets = set((cfg.get("secrets") or {}).keys())
    total_replicas = 0
    total_mem = 0.0
    total_cpus = 0.0

    for name, service in services.items():
        if not isinstance(service, dict):
            add(name, "invalid_service")
            continue

        # Pauschal verbotene Schlüssel
        if service.get("privileged"):
            add(name, "privileged", True)
        for key in (
            "network_mode", "cap_add", "security_opt", "sysctls", "extra_hosts", "links",
            "devices", "device_cgroup_rules", "volumes_from", "ports",
            "dns", "dns_search", "dns_opt", "logging", "gpus",
        ):
            if service.get(key):
                add(name, key, service[key])
        for key in ("pid", "ipc", "uts", "userns_mode", "cgroup"):
            if str(service.get(key, "")).lower() == "host":
                add(name, key + "_host", service[key])
        if service.get("oom_kill_disable"):
            add(name, "oom_kill_disable", True)
        for key in ("oom_score_adj", "mem_swappiness"):
            if key in service:
                add(name, key, service[key])
        for limit_name in (service.get("ulimits") or {}):
            if limit_name != "nofile":
                add(name, "ulimits", limit_name)
        shm = parse_size(service.get("shm_size"))
        if shm is not None and shm > MAX_SHM:
            add(name, "shm_size", service.get("shm_size"))
        grace = parse_duration(service.get("stop_grace_period"))
        if grace is not None and grace > MAX_GRACE_SECONDS:
            add(name, "stop_grace_period", service.get("stop_grace_period"))

        # Labels der Plattform
        for key, _ in as_pairs(service.get("labels")):
            if key.startswith("aiploy.") or key.startswith("com.docker.compose."):
                add(name, "platform_label", key)

        # Image-Herkunft
        if is_local_image(service.get("image")):
            add(name, "local_image", service.get("image"))

        # Build
        build = service.get("build")
        if isinstance(build, dict):
            if str(build.get("network", "")).lower() == "host":
                add(name, "build_network_host", build.get("network"))
            if build.get("extra_hosts"):
                add(name, "build_extra_hosts", build.get("extra_hosts"))
            context = build.get("context", ".")
            if not within_repo(context, repo_root):
                add(name, "build_context_outside_repo", context)

        # Dateien, die in den Container gelangen
        for entry in as_list(service.get("env_file")):
            path = entry.get("path") if isinstance(entry, dict) else entry
            if not within_repo(path, repo_root):
                add(name, "env_file_outside_repo", path)
        for entry in as_list(service.get("configs")):
            source = entry.get("source") if isinstance(entry, dict) else entry
            if isinstance(source, str) and source not in top_configs and not within_repo(source, repo_root):
                add(name, "config_outside_repo", source)
        for entry in as_list(service.get("secrets")):
            source = entry.get("source") if isinstance(entry, dict) else entry
            if isinstance(source, str) and source not in top_secrets and not within_repo(source, repo_root):
                add(name, "secret_outside_repo", source)

        # Volumes (nach dem Auflösen immer in langer Syntax)
        for volume in service.get("volumes") or []:
            if not isinstance(volume, dict):
                add(name, "invalid_volume", volume)
                continue
            kind = volume.get("type")
            source = volume.get("source") or ""
            if kind == "npipe" or (isinstance(source, str) and (source.startswith("//") or "\\\\.\\pipe\\" in source)):
                add(name, "npipe_volume", source)
            elif kind == "bind":
                if not within_repo(volume.get("source"), repo_root):
                    add(name, "bind_mount_outside_repo", volume.get("source"))
            elif kind == "volume":
                if volume.get("external"):
                    add(name, "external_volume", volume.get("source"))
                if volume.get("driver_opts"):
                    add(name, "volume_driver_opts", volume.get("driver_opts"))
            elif kind != "tmpfs":
                add(name, "unknown_volume_type", kind)

        # Statische Adressen
        networks = service.get("networks")
        if isinstance(networks, dict):
            for net_name, net_cfg in networks.items():
                if isinstance(net_cfg, dict) and (net_cfg.get("ipv4_address") or net_cfg.get("ipv6_address")):
                    add(name, "static_ip", net_name)

        # deploy
        deploy = service.get("deploy")
        replicas = 1
        mem = DEFAULT_MEM
        cpus = DEFAULT_CPUS
        if isinstance(deploy, dict):
            try:
                replicas = int(deploy.get("replicas", 1) or 1)
            except (TypeError, ValueError):
                replicas = 1
            if replicas > MAX_REPLICAS_SERVICE:
                add(name, "too_many_replicas", replicas)
            if deploy.get("placement"):
                add(name, "deploy_placement", deploy.get("placement"))
            if str(deploy.get("mode", "")).lower() == "global":
                add(name, "deploy_mode_global", deploy.get("mode"))
            limits = ((deploy.get("resources") or {}).get("limits") or {})
            mem = parse_size(limits.get("memory")) or DEFAULT_MEM
            cpus = parse_cpus(limits.get("cpus")) or DEFAULT_CPUS
        mem = min(mem, MAX_MEM_SERVICE)
        cpus = min(cpus, MAX_CPUS_SERVICE)
        total_replicas += replicas
        total_mem += mem * replicas
        total_cpus += cpus * replicas

    # Top-Level: Netze, Volumes, Configs, Secrets
    for net_name, net_cfg in (cfg.get("networks") or {}).items():
        if isinstance(net_cfg, dict):
            if net_cfg.get("external"):
                add("-", "external_network", net_name)
            if net_cfg.get("driver_opts"):
                add("-", "network_driver_opts", net_name)
            if net_cfg.get("ipam"):
                add("-", "network_ipam", net_name)
    for vol_name, vol_cfg in (cfg.get("volumes") or {}).items():
        if isinstance(vol_cfg, dict):
            if vol_cfg.get("external"):
                add("-", "external_volume", vol_name)
            if vol_cfg.get("driver_opts"):
                add("-", "volume_driver_opts", vol_name)
    for cfg_name, cfg_entry in (cfg.get("configs") or {}).items():
        if isinstance(cfg_entry, dict) and cfg_entry.get("file") and not within_repo(cfg_entry["file"], repo_root):
            add("-", "config_outside_repo", cfg_entry["file"])
    for sec_name, sec_entry in (cfg.get("secrets") or {}).items():
        if isinstance(sec_entry, dict) and sec_entry.get("file") and not within_repo(sec_entry["file"], repo_root):
            add("-", "secret_outside_repo", sec_entry["file"])

    if total_replicas > MAX_REPLICAS_STACK:
        add("-", "too_many_replicas_total", total_replicas)
    if total_mem > MAX_MEM_STACK:
        add("-", "stack_memory_exceeded", int(total_mem))
    if total_cpus > MAX_CPUS_STACK:
        add("-", "stack_cpu_exceeded", round(total_cpus, 2))
    return violations


def scan_raw_file(path, repo_root, violations, seen=None, depth=0):
    """Roh-YAML-Scan für Schlüssel, die `docker compose config` verwirft.

    Compose v5 lässt u. a. `env_file` und `mem_swappiness` aus der aufgelösten
    Konfiguration fallen; `env_file` wird zur Laufzeit aber gelesen. Deshalb
    werden diese Schlüssel zusätzlich in den Rohdateien geprüft, inklusive
    per include/extends eingebundener Dateien.
    """
    if seen is None:
        seen = set()
    if depth > 8:
        return
    real = os.path.realpath(path)
    if real in seen:
        return
    seen.add(real)
    try:
        import yaml  # python3-yaml, auf der Ziel-VM installiert
    except ImportError:
        violations.append({"service": "-", "rule": "raw_scan_unavailable", "value": "python3-yaml fehlt"})
        return
    try:
        doc = yaml.safe_load(open(path, encoding="utf-8")) or {}
    except Exception as exc:  # defektes YAML behandelt der Resolver; hier nur sammeln, was geht
        violations.append({"service": "-", "rule": "invalid_raw_yaml", "value": str(exc)[:120]})
        return
    if not isinstance(doc, dict):
        return
    base = os.path.dirname(real)
    for entry in doc.get("include") or []:
        inc = entry.get("path") if isinstance(entry, dict) else entry
        if isinstance(inc, str):
            scan_raw_file(os.path.join(base, inc), repo_root, violations, seen, depth + 1)
    for svc_name, svc in (doc.get("services") or {}).items():
        if not isinstance(svc, dict):
            continue
        if "mem_swappiness" in svc:
            violations.append({"service": svc_name, "rule": "mem_swappiness", "value": svc.get("mem_swappiness")})
        for entry in as_list(svc.get("env_file")):
            p = entry.get("path") if isinstance(entry, dict) else entry
            if isinstance(p, str) and not within_repo(p, repo_root):
                violations.append({"service": svc_name, "rule": "env_file_outside_repo", "value": p})
        ext = svc.get("extends")
        if isinstance(ext, dict) and isinstance(ext.get("file"), str):
            scan_raw_file(os.path.join(base, ext["file"]), repo_root, violations, seen, depth + 1)


def main(argv=None):
    parser = argparse.ArgumentParser(description="Policy-Validator für aufgelöste Compose-Konfigurationen")
    parser.add_argument("path", nargs="?", default="-", help="JSON-Datei oder - für stdin")
    parser.add_argument("--repo-root", default=None, help="Wurzelverzeichnis des Repositorys für Pfadprüfungen")
    parser.add_argument("--raw-compose", action="append", default=[], help="Rohdatei der Compose-Konfiguration (zusätzlich zum Resolved-JSON)")
    args = parser.parse_args(argv)
    try:
        raw = sys.stdin.read() if args.path == "-" else open(args.path, encoding="utf-8").read()
        cfg = json.loads(raw)
    except Exception as exc:  # Lese- oder JSON-Fehler
        print(json.dumps({"error": str(exc)}, ensure_ascii=False))
        return 2
    violations = validate(cfg, args.repo_root)
    for raw_path in args.raw_compose:
        scan_raw_file(raw_path, args.repo_root, violations)
    print(json.dumps({"violations": violations}, indent=2, ensure_ascii=False))
    return 1 if violations else 0


if __name__ == "__main__":
    sys.exit(main())
