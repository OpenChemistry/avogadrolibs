"""
connect.build_supercell() against the fake RPC server.
"""

import pytest

from _load_avogadro import load_connect_module

RPCError = load_connect_module().RPCError

RESULT = {
    "atomCount": 16,
    "fellBackToAtoms": False,
    "filledFromSymmetry": True,
}


def test_build_supercell_counts(avo, fake_server):
    fake_server.set_result(
        "buildSupercell", {"status": "finished", "data": RESULT}
    )
    assert avo.build_supercell(2, 3) == RESULT
    request = fake_server.requests[-1]
    assert request["method"] == "buildSupercell"
    assert request["params"] == {"a": 2, "b": 3, "wait": True}


def test_build_supercell_range(avo, fake_server):
    fake_server.set_result(
        "buildSupercell", {"status": "finished", "data": RESULT}
    )
    avo.build_supercell(
        range_min=(-0.5, -0.5, -0.5),
        range_max=(1.5, 1.5, 1.5),
        packing_mode="centroid",
        fill_from_symmetry=False,
        periodic_bonds=False,
    )
    assert fake_server.requests[-1]["params"] == {
        "rangeMin": [-0.5, -0.5, -0.5],
        "rangeMax": [1.5, 1.5, 1.5],
        "packingMode": "centroid",
        "fillFromSymmetry": False,
        "periodicBonds": False,
        "wait": True,
    }


def test_build_supercell_error(avo, fake_server):
    fake_server.set_error(
        "buildSupercell", -2, "Nothing fits in the requested range."
    )
    with pytest.raises(RPCError):
        avo.build_supercell(a=1)
