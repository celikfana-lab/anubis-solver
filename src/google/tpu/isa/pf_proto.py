#!/usr/bin/env python3
"""Load the pxc `FileDescriptorSet` extracted by `pfdesc.py` into a pool.

    from pf_proto import load, cls
    pool = load("pf_descriptors.pb")
    Program = cls(pool, "asic_sw.deepsea.pxc.isa.TensorCoreProgram")

`load` adds files in dependency order; adding them in set order fails on
forward references (e.g. VectorAlu1 before shared_isa_base).

Works on protobuf 4.21 (system) and 7.x (venv): `GetMessageClass` is used when
present, otherwise `MessageFactory(pool).GetPrototype`.
"""
from google.protobuf import descriptor_pb2, descriptor_pool, message_factory


def load(path):
    fds = descriptor_pb2.FileDescriptorSet()
    with open(path, "rb") as f:
        fds.ParseFromString(f.read())
    by_name = {f.name: f for f in fds.file}
    pool = descriptor_pool.DescriptorPool()
    done = set()
    visiting = set()

    def add(name):
        if name in done:
            return
        if name in visiting:
            raise RuntimeError("dependency cycle at " + name)
        visiting.add(name)
        f = by_name.get(name)
        if f is None:
            # builtin / not embedded (google/protobuf/*)
            done.add(name)
            return
        for dep in f.dependency:
            add(dep)
        pool.Add(f)
        done.add(name)

    for f in fds.file:
        add(f.name)
    return pool


def cls(pool, name):
    desc = pool.FindMessageTypeByName(name)
    try:
        return message_factory.GetMessageClass(desc)
    except AttributeError:
        factory = message_factory.MessageFactory(pool)
        return factory.GetPrototype(desc)


if __name__ == "__main__":
    import sys
    pool = load(sys.argv[1] if len(sys.argv) > 1 else "pf_descriptors.pb")
    name = sys.argv[2] if len(sys.argv) > 2 else \
        "asic_sw.deepsea.pxc.isa.TensorCoreProgram"
    desc = pool.FindMessageTypeByName(name)
    print(desc.full_name)
    for f in desc.fields:
        print("  %3d %-20s type=%d %s" % (
            f.number, f.name, f.type,
            f.message_type.full_name if f.message_type else
            (f.enum_type.full_name if f.enum_type else "")))
