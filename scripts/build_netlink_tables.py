"""Generate offline Netlink tables from a local Linux tree (build-only PyYAML).

Uses the kernel's YNL spec loader to resolve directional operation numbers and
attribute-set inheritance. No runtime dependencies or network access required.
"""
import ast
import hashlib
import json
from pathlib import Path
import re
import sys


def clean(value):
    if isinstance(value,dict):
        return {k:clean(v) for k,v in value.items() if k not in ('doc','checks','deprecated')}
    if isinstance(value,list):
        return [clean(v) for v in value]
    return value


def number(expression, constants):
    expression = re.sub(r'(?<=[0-9a-fA-F])[uUlL]+\b','',expression.strip())
    tree = ast.parse(expression,mode='eval')
    def visit(n):
        if isinstance(n,ast.Constant) and type(n.value) is int:return n.value
        if isinstance(n,ast.Name):return constants[n.id]
        if isinstance(n,ast.UnaryOp) and isinstance(n.op,(ast.USub,ast.Invert,ast.UAdd)):
            v=visit(n.operand)
            return -v if isinstance(n.op,ast.USub) else ~v if isinstance(n.op,ast.Invert) else v
        if isinstance(n,ast.BinOp):
            a,b=visit(n.left),visit(n.right)
            if isinstance(n.op,ast.Add):return a+b
            if isinstance(n.op,ast.Sub):return a-b
            if isinstance(n.op,ast.BitOr):return a|b
            if isinstance(n.op,ast.LShift) and 0<=b<=64:return a<<b
        raise ValueError('unsupported constant expression')
    return visit(tree.body)


def main(root, output, mode='all'):
    root,output=Path(root),Path(output)
    sys.path.insert(0,str(root/'tools/net/ynl/lib'))
    if mode != 'uapi-only':
        from nlspec import SpecFamily
    result={'source':'https://cdn.kernel.org/pub/linux/kernel/v6.x/linux-6.8.tar.xz',
            'version':'6.8','sources':{},'families':{},'enums':{},'constants':{}}
    if mode == 'uapi-only':
        result=json.loads(output.read_text(encoding='utf-8'))
        result['enums']={}
    for path in ([] if mode=='uapi-only' else sorted((root/'Documentation/netlink/specs').glob('*.yaml'))):
        family=SpecFamily(str(path),schema_path='')
        spec=clean(family.yaml)
        spec['attribute-sets']={s.name:{str(a.value):clean(a.yaml) for a in s.attrs.values()}
                                for s in family.attr_sets.values()}
        spec['operations']={direction:{str(k):{'name':op.name,
                        'attribute-set':getattr(op,'attr_set',None).name if getattr(op,'attr_set',None) else None,
                        'fixed-header':op.fixed_header,'is_notification':op.is_async}
                         for k,op in mapping.items()}
                         for direction,mapping in (('request',family.req_by_value),('reply',family.rsp_by_value))}
        result['families'][family.name]=spec
        result['sources'][str(path.relative_to(root))]=hashlib.sha256(path.read_bytes()).hexdigest()
    uapi=root/'include/uapi/linux'
    paths=list((uapi/'netfilter').glob('*.h'))+list((uapi/'netfilter').glob('ipset/*.h'))
    paths += [uapi/name for name in ('netlink.h','genetlink.h','audit.h','rtnetlink.h','if_link.h',
        'if_addr.h','neighbour.h','fib_rules.h','wireguard.h','nl80211.h','openvswitch.h',
        'inet_diag.h','unix_diag.h','netlink_diag.h','packet_diag.h','sock_diag.h','connector.h','cn_proc.h','xfrm.h')]
    constants={'NLMSG_MIN_TYPE':16}
    for path in sorted(paths):
        raw=path.read_text(encoding='utf-8')
        text=re.sub(r'/\*.*?\*/|//[^\n]*','',raw,flags=re.S).replace('\\\n',' ')
        docs={m[1]:' '.join(m[2].split()) for m in re.finditer(r'@([A-Z][A-Z0-9_]+):([^@]*?)(?=\n\s*\*\s*@|\*/)',raw,re.S)}
        for _ in range(2):
            for m in re.finditer(r'^\s*#define\s+(\w+)[ \t]+([^\n]+)',text,re.M):
                try:constants[m[1]]=number(m[2],constants)
                except (ValueError,SyntaxError,KeyError,TypeError):pass
        for match in re.finditer(r'\benum\s*(\w*)\s*\{([^{}]+)\}',text):
            fields,prev={},-1
            entries=[e for e in re.sub(r'^\s*#.*$','',match[2],flags=re.M).split(',') if e.strip()]
            for index,entry in enumerate(entries):
                parts=entry.strip().split('=',1)
                name=parts[0].strip()
                if not re.fullmatch(r'\w+',name):continue
                try:value=number(parts[1],constants) if len(parts)>1 else prev+1
                except (ValueError,SyntaxError,KeyError,TypeError):break
                prev=value;constants[name]=value
                if name.startswith('__') or (name.endswith('_MAX') and index==len(entries)-1):continue
                fields[str(value)]={'name':name,'description':docs.get(name,'')}
            if fields:
                key=match[1] or next(iter(fields.values()))['name']
                result['enums'][key]=fields
        result['sources'][str(path.relative_to(root))]=hashlib.sha256(path.read_bytes()).hexdigest()
    result['constants']=constants
    output.write_text(json.dumps(result,ensure_ascii=False,separators=(',',':'))+'\n',encoding='utf-8')


if __name__=='__main__':main(*sys.argv[1:])
