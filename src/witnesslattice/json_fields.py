"""Reject ambiguous repeated keys when reading JSON documents."""


class DuplicateJSONFieldError(ValueError):
    """A JSON document supplied more than one value for a field."""


def unique_fields(pairs: list[tuple]) -> dict:
    fields = {}
    for key, value in pairs:
        if key in fields:
            raise DuplicateJSONFieldError("Document contains duplicate JSON fields")
        fields[key] = value
    return fields
