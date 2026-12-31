#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""exposia_config.py — Lecture centralisée de config.yaml (clés API)."""

import os
import stat
import sys

import exposia_paths

__all__ = ["CONFIG_FILENAME", "config_path", "load_config", "get_api_key", "permission_warning"]

CONFIG_FILENAME = "config.yaml"
KNOWN_KEYS = ("shodan", "nvd", "ransomware_live")
ENV_VARS = {"shodan": "SHODAN_API_KEY", "nvd": "NVD_API_KEY", "ransomware_live": "RANSOMWARE_LIVE_API_KEY"}

_config_cache = None


def config_path():
    """Chemin absolu de config.yaml (racine du projet)."""
    return os.path.join(exposia_paths.project_root(), CONFIG_FILENAME)


def load_config():
    """Contenu de config.yaml sous forme de dict ({} si le fichier est absent)."""
    global _config_cache
    if _config_cache is not None:
        return _config_cache

    path = config_path()
    data = {}
    if os.path.exists(path):
        try:
            import yaml
        except ImportError as e:
            raise RuntimeError("PyYAML est requis pour lire config.yaml : pip install pyyaml") from e
        with open(path, encoding="utf-8") as f:
            try:
                data = yaml.safe_load(f) or {}
            except yaml.YAMLError as e:
                raise ValueError(f"{path} : YAML invalide ({e})") from e
        if not isinstance(data, dict):
            raise ValueError(f"{path} : format invalide (une section api_keys est attendue)")

    _config_cache = data
    return data


def get_api_key(name):
    """Clé API `name` : variable d'environnement, sinon api_keys.<name> de config.yaml ; None si absente ou vide."""
    env_value = os.environ.get(ENV_VARS.get(name, ""), "").strip()
    if env_value:
        return env_value
    keys = load_config().get("api_keys") or {}
    if not isinstance(keys, dict):
        raise ValueError(f"{config_path()} : api_keys doit être une section clé: valeur")
    value = keys.get(name)
    value = "" if value is None else str(value).strip()
    return value or None


_NO_CHMOD_FS = {"vboxsf", "vmhgfs", "fuse.vmhgfs-fuse", "9p", "drvfs", "cifs", "smb3"}


def _filesystem_type(path):
    """Type du système de fichiers qui porte path (Linux, /proc/mounts), ou None."""
    try:
        target = os.path.realpath(path)
        best, fstype = "", None
        with open("/proc/mounts", encoding="utf-8") as f:
            for line in f:
                parts = line.split()
                if len(parts) < 3:
                    continue
                mount = parts[1].replace("\\040", " ")
                if (target == mount or target.startswith(mount.rstrip("/") + "/")) and len(mount) > len(best):
                    best, fstype = mount, parts[2]
        return fstype
    except OSError:
        return None


def permission_warning():
    """Message d'alerte si config.yaml est lisible par d'autres utilisateurs (POSIX), sinon None."""
    path = config_path()
    if os.name != "posix" or not os.path.exists(path):
        return None
    mode = os.stat(path).st_mode
    if mode & (stat.S_IRWXG | stat.S_IRWXO):
        fstype = _filesystem_type(path)
        if fstype in _NO_CHMOD_FS:
            return (f"{path} est sur un dossier partagé ({fstype}) où chmod est sans effet : "
                    f"placez les clés dans les variables d'environnement {', '.join(sorted(ENV_VARS.values()))} "
                    f"ou déplacez le projet hors du partage")
        return f"{path} est lisible par d'autres utilisateurs : chmod 600 {path}"
    return None


if __name__ == "__main__":
    env_keys = any(os.environ.get(var, "").strip() for var in ENV_VARS.values())
    if not os.path.exists(config_path()) and not env_keys:
        print(f"ABSENT {config_path()}")
        sys.exit(2)
    try:
        for key_name in KNOWN_KEYS:
            print(f"{key_name}={'ok' if get_api_key(key_name) else 'vide'}")
    except Exception as exc:
        print(f"ERREUR {exc}")
        sys.exit(1)
    warning = permission_warning()
    if warning:
        print(f"PERM {warning}")
    sys.exit(0)
