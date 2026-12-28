"""Read the YAML files that come with the package. What a customer wrote goes through `rules.parse` instead."""
import yaml

# PyYAML in C, where it was built with it. The Python inside the scanner image may not have that.
LOADER = getattr(yaml, 'CSafeLoader', yaml.SafeLoader)


def read(path):
    return yaml.load(path.read_text(encoding='utf-8'), LOADER)
