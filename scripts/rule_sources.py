"""Resolve public rule feeds and safely download a single snapshot of each."""
from dataclasses import dataclass
import hashlib
import http.client
import ipaddress
import os
from pathlib import Path
import socket
import ssl
import tempfile
import time
from urllib.parse import urlsplit, urljoin
import yaml

class SourceError(ValueError):
    pass

@dataclass(frozen=True)
class Source:
    key: str
    url: str
    behavior: str
    format: str

def validate_url(url: str, *, redirect=False):
    if not isinstance(url, str) or any(c.isspace() or ord(c)<32 for c in url):
        raise SourceError("Invalid source URL")
    try:
        p = urlsplit(url)
        host = p.hostname
        port = p.port
    except ValueError:
        raise SourceError("Invalid source URL") from None
    if (p.scheme != "https" or not host or p.username is not None or p.password is not None
            or port not in (None, 443) or p.fragment or (p.query and not redirect)):
        raise SourceError("Only public HTTPS sources without credentials/query are supported")
    if host.lower().rstrip(".") == "localhost" or host.lower().endswith((".localhost", ".local", ".internal")):
        raise SourceError("Local source forbidden")
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        if "." not in host or not host.isascii():
            raise SourceError("Public DNS hostname required")
    else:
        if not ip.is_global or ip.is_multicast:
            raise SourceError("Non-public address forbidden")
    return p

def public_addresses(host: str) -> list[str]:
    try:
        addr = sorted({item[4][0] for item in socket.getaddrinfo(host,443,type=socket.SOCK_STREAM)})
    except OSError:
        raise SourceError("Source DNS lookup failed") from None
    if not addr or any(not ipaddress.ip_address(x).is_global or ipaddress.ip_address(x).is_multicast for x in addr):
        raise SourceError("Source resolves to a non-public address")
    return addr

def _source(key, value):
    if not isinstance(value, dict):
        raise SourceError(f"Missing provider: {key}")
    behavior, fmt = value.get("behavior"), value.get("format")
    expected = key.rsplit("@", 1)[-1]
    if behavior not in ("domain", "ipcidr") or behavior != expected or fmt not in ("mrs", "text"):
        raise SourceError(f"Unsupported behavior or format: {key}")
    if value.get("type","http") != "http":
        raise SourceError(f"Unsupported provider type: {key}")
    url = value.get("url")
    validate_url(url)
    return Source(key, url, behavior, fmt)

def load_sources(stash_text: str, map_text: str) -> dict[str, Source]:
    try:
        stash, mapping = yaml.safe_load(stash_text), yaml.safe_load(map_text)
        providers = stash["rule-providers"]
        independent = mapping.get("independent", {})
        keys = {key for group in mapping["outputs"].values() for key in group}
        keys.update(independent)
        return {key: _source(key, independent[key] if key in independent else providers.get(key))
                for key in sorted(keys)}
    except (yaml.YAMLError, KeyError, TypeError, AttributeError) as e:
        raise SourceError("Invalid Stash YAML or rules map") from e

def _request(url):
    p = validate_url(url, redirect=True)
    addresses = public_addresses(p.hostname)
    conn = http.client.HTTPSConnection(p.hostname, timeout=30, context=ssl.create_default_context())
    # Resolve once, connect only to one of the checked public addresses; TLS uses original host.
    def connect_checked(address, timeout=None, source_address=None):
        last = None
        for ip in addresses:
            try:
                return socket.create_connection((ip, 443), timeout, source_address)
            except OSError as e:
                last = e
        raise last or OSError("no reachable public address")
    conn._create_connection = connect_checked
    try:
        route = p.path or "/"
        if p.query:
            route += "?" + p.query
        conn.request("GET", route, headers={"User-Agent":"ShadowRocket-rules-builder/1","Accept-Encoding":"identity"})
        response = conn.getresponse()
        status = response.status
        headers = {k.lower():v for k,v in response.getheaders()}
        if status != 200:
            conn.close()
            return status, headers, ()
        def stream():
            try:
                while True:
                    chunk = response.read(64*1024)
                    if not chunk:
                        break
                    yield chunk
            finally:
                conn.close()
        return status, headers, stream()
    except Exception:
        conn.close()
        raise

def fetch_https(url: str, destination: Path, *, max_bytes=128*1024*1024) -> str:
    validate_url(url)
    destination = Path(destination)
    destination.parent.mkdir(parents=True, exist_ok=True)
    for attempt in range(3):
        current = url
        tmp = None
        try:
            for _ in range(8):
                status, headers, chunks = _request(current)
                if status in (301,302,303,307,308):
                    if not headers.get("location"):
                        raise SourceError("Redirect without location")
                    current = urljoin(current, headers["location"])
                    validate_url(current, redirect=True)
                    continue
                if status in (429,500,502,503,504):
                    raise OSError(f"Transient HTTP {status}")
                if status != 200:
                    raise SourceError(f"HTTP {status}")
                h, count = hashlib.sha256(), 0
                try:
                    with tempfile.NamedTemporaryFile(dir=destination.parent, delete=False) as out:
                        tmp = Path(out.name)
                        for chunk in chunks:
                            count += len(chunk)
                            if count > max_bytes:
                                raise SourceError("Source exceeds byte limit")
                            h.update(chunk)
                            out.write(chunk)
                    if count == 0:
                        raise SourceError("Empty source")
                    length = headers.get("content-length")
                    if length is not None and (not length.isdecimal() or count != int(length)):
                        raise SourceError("Incomplete HTTP body")
                    os.replace(tmp, destination)
                    tmp = None
                    return h.hexdigest()
                finally:
                    if hasattr(chunks, "close"):
                        chunks.close()
            raise SourceError("Too many redirects")
        except (OSError, http.client.HTTPException):
            if attempt == 2:
                raise SourceError("Download failed after retries") from None
            time.sleep(2**attempt)
        finally:
            if tmp is not None:
                tmp.unlink(missing_ok=True)
    raise SourceError("Download failed")
