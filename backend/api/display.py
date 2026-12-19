"""Privacy defaults for saved inventory and finding locations."""


def display_location(value: str | None) -> str | None:
    if not value:
        return value
    location = value.partition("?")[0].partition("#")[0]
    scheme, separator, rest = location.partition("://")
    if not separator:
        scheme, rest = "", location
    prefix = "//" if rest.startswith("//") else ""
    authority, slash, path = rest[len(prefix):].partition("/")
    return scheme + separator + prefix + authority.rsplit("@", 1)[-1] + slash + path
