"""Project exceptions."""


class YaraDecError(Exception):
    """Base error for expected failures."""


class FormatError(YaraDecError):
    """The compiled file is malformed or outside the supported layout."""


class ResourceLimit(FormatError):
    """The file exceeds a configured, hard-capped resource ceiling."""


class Cancelled(YaraDecError):
    """A caller cancelled a bounded scan before it finished."""


class DecodeError(YaraDecError):
    """Condition bytecode cannot be decoded safely."""


class UnsupportedConstruct(YaraDecError):
    """A decoded construct has no faithful reconstruction yet."""
