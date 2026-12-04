"""Scalar edits preserve comments, whitespace and unrelated YAML using parser offsets."""

import yaml

from .policy_management import PolicyError, parse


def patch_source(source, path, value):
    if any(isinstance(token,(yaml.tokens.AliasToken,yaml.tokens.AnchorToken)) for token in yaml.scan(source)):
        raise PolicyError('editor.path','edit anchored YAML in source mode')
    doc = parse(source)
    node = yaml.compose(source)
    for key in path:
        if not isinstance(node,yaml.MappingNode):
            raise PolicyError('editor.path','only existing scalar fields can be edited visually')
        node = next((v for k,v in node.value if k.value==key),None)
    if not isinstance(node,yaml.ScalarNode) or type(value) not in (str,int,bool):
        raise PolicyError('editor.path','only scalar changes supported; use YAML for structure')
    replacement = yaml.safe_dump(value,default_flow_style=True).removesuffix('...\n').strip()
    updated = source[:node.start_mark.index]+replacement+source[node.end_mark.index:]
    doc = parse(updated)
    return {'source':updated,'policy':doc}
