"""Wire protocol. Requests carry release identity, never commands or secrets."""
import json
import re
from urllib.parse import urlsplit

MAX_REQUEST = 32768
SLUG = re.compile(r"[a-z][a-z0-9-]{0,23}\Z")
SERVICE = re.compile(r"[a-z][a-z0-9_-]{0,39}\Z")
VAR = re.compile(r"DEPLOY_IMAGE_[A-Z][A-Z0-9_]{0,39}\Z")
RELEASE = re.compile(r"[a-f0-9]{40}\Z")
# Explicit registry and repository; no tags, shell expressions or implicit Docker Hub names.
REPO = re.compile(r"[a-z0-9][a-z0-9.-]*(?::[0-9]{1,5})?/[a-z0-9]+(?:[._-][a-z0-9]+)*(?:/[a-z0-9]+(?:[._-][a-z0-9]+)*)+\Z")
DIGEST = re.compile(r"sha256:[a-f0-9]{64}\Z")


class Rejected(ValueError):
    """A safe, operator-readable validation failure."""


def require(condition, message):
    if not condition:
        raise Rejected(message)


def exact_keys(value, keys):
    require(isinstance(value, dict) and set(value) == set(keys), "Unexpected or missing fields")


def unique_object(pairs):
    obj = {}
    for key, val in pairs:
        require(key not in obj, "Duplicate JSON key")
        obj[key] = val
    return obj


def decode(data):
    require(len(data) <= MAX_REQUEST, "JSON too large")
    try:
        return json.loads(data, object_pairs_hook=unique_object)
    except (ValueError, UnicodeError, RecursionError) as exc:
        raise Rejected("Invalid JSON") from exc


def slug(value):
    require(isinstance(value, str) and SLUG.fullmatch(value), "Invalid application identifier")
    return value


def target(app, environment):
    slug(app)
    require(environment in ("staging", "production"), "Invalid environment")
    return f"infra-{app}-{environment}"


def image_reference(value):
    require(isinstance(value, str) and len(value) <= 256 and value.count("@") == 1,
            "Image must be registry/repository@sha256:digest")
    repository, digest = value.split("@")
    require(REPO.fullmatch(repository) and DIGEST.fullmatch(digest), "Invalid image repository or digest")
    return repository


def release_fields(value):
    exact_keys(value, ("release", "images"))
    require(isinstance(value["release"], str) and RELEASE.fullmatch(value["release"]), "Invalid release SHA")
    images = value["images"]
    require(isinstance(images, dict) and 1 <= len(images) <= 16, "Invalid image mapping")
    for service, image in images.items():
        require(SERVICE.fullmatch(service), "Invalid service name")
        image_reference(image)
    return value


def request(value, app, environment):
    require(isinstance(value, dict), "Invalid request")
    operation = value.get("operation")
    keys = ["version", "app", "environment", "operation"]
    if operation == "deploy":
        keys += ["release", "images"]
    exact_keys(value, keys)
    require(type(value["version"]) is int and value["version"] == 1, "Unsupported protocol")
    target(app, environment)
    require(value["app"] == app and value["environment"] == environment, "Target mismatch")
    require(operation in ("deploy", "rollback", "status"), "Unknown operation")
    if operation == "deploy":
        release_fields({k: value[k] for k in ("release", "images")})
    return value


def manifest(value):
    exact_keys(value, ["version", "images", "static_images", "health_url", "health_timeout",
                       "wait_timeout", "minimum_free_mib"])
    require(type(value["version"]) is int and value["version"] == 1, "Unsupported manifest")
    images, static = value["images"], value["static_images"]
    require(isinstance(images, dict) and 1 <= len(images) <= 16 and isinstance(static, dict)
            and len(static) <= 16 and not (images.keys() & static.keys()), "Invalid service mapping")
    variables = set()
    for name, spec in images.items():
        require(SERVICE.fullmatch(name), "Invalid service name")
        exact_keys(spec, ["repository", "variable"])
        repo, variable = spec["repository"], spec["variable"]
        require(isinstance(repo, str) and REPO.fullmatch(repo), "Invalid allowed repository")
        require(isinstance(variable, str) and VAR.fullmatch(variable) and variable not in variables,
                "Invalid or duplicate image variable")
        variables.add(variable)
    for name, ref in static.items():
        require(SERVICE.fullmatch(name), "Invalid static service")
        image_reference(ref)
    for key, lo, hi in (("health_timeout", 5, 180), ("wait_timeout", 10, 300), ("minimum_free_mib", 512, 1048576)):
        require(type(value[key]) is int and lo <= value[key] <= hi, f"Invalid {key}")
    url = value["health_url"]
    require(isinstance(url, str) and len(url) <= 512 and "\n" not in url and "\r" not in url, "Invalid health URL")
    try:
        parsed = urlsplit(url)
        allowed = parsed.scheme == "https" or (
            parsed.scheme == "http" and parsed.hostname in ("127.0.0.1", "::1", "localhost"))
        require(allowed and parsed.hostname and not parsed.username and not parsed.password and not parsed.fragment,
                "Health URL must be HTTPS or local HTTP")
        _ = parsed.port
    except ValueError as exc:
        raise Rejected("Invalid health URL") from exc
    return value


def permitted_release(value, spec):
    release_fields(value)
    require(set(value["images"]) == set(spec["images"]), "Missing or additional deployable service")
    for name, image in value["images"].items():
        require(image_reference(image) == spec["images"][name]["repository"], "Image repository is not authorized")
    return value
