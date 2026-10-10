#!/usr/bin/env python3
"""Verify A-03 layout against pinned upstream vectors; not an RLC runtime parser.

Uses only Python's standard library. This does not execute OCUDU, measure
coverage, or replace the team's mutation API. Run from any working directory.
Golden headers/expected fields: OCUDU ef6f83ce1c tests/unittests/rlc/
rlc_um_pdu_test.cpp and rlc_am_pdu_test.cpp, with short synthetic payloads.
"""
import json
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[3]
CATALOG = json.loads((ROOT / 'schemas/rlc_pdu_schema.json').read_text())
PROFILES = {p['id']: p for p in CATALOG['profiles']}


def read_fields(wire, fields):
    values = {}
    for field in fields:
        offset, width = field['bit_offset'], field['bit_width']
        if len(wire) * 8 < offset + width:
            raise ValueError('truncated field: ' + field['name'])
        bits = int.from_bytes(wire, 'big')
        values[field['name']] = (bits >> (len(wire) * 8 - offset - width)) & ((1 << width) - 1)
    return values


def inspect_wire(profile_id, wire):
    profile = PROFILES[profile_id]
    if profile['pdu_kind'] == 'data':
        selector = profile['variants'][0]['fields']
        si_field = next(f for f in selector if f['name'] == 'SI')
        si = read_fields(wire, [si_field])['SI']
        variant = next(v for v in profile['variants'] if v['select']['SI'] == si)
        values = read_fields(wire, variant['fields'])
        if len(wire) < variant['header_bytes'] + profile['minimum_payload_bytes']:
            raise ValueError('missing data field')
        return values, variant['header_bytes'], []
    values = read_fields(wire, profile['fields'])
    offset, e1, nacks = profile['header_bytes'], values['E1'], []
    while e1:
        selectors = [f for f in profile['nacks']['variants'][0]['fields'] if f['name'] in ('E2', 'E3')]
        flags = read_fields(wire[offset:], selectors)
        variant = next(v for v in profile['nacks']['variants'] if v['select'] == flags)
        nack = read_fields(wire[offset:], variant['fields'])
        nacks.append(nack)
        e1 = nack['E1']
        offset += variant['bytes']
    if offset != len(wire):
        raise ValueError('unconsumed STATUS bytes')
    return values, offset, nacks


class SchemaChecks(unittest.TestCase):
    def test_all_profiles_and_config_axes(self):
        self.assertEqual(set(PROFILES), {'um6','um12','am_data12','am_data18','am_status12','am_status18'})
        self.assertEqual(CATALOG['config_contract']['out_of_band'], ['mode','pdu_kind','sn_bits'])
        self.assertEqual(CATALOG['si_values'], {'0':'full_sdu','1':'first_segment','2':'last_segment','3':'middle_segment'})

    def test_each_layout_covers_exactly_its_declared_header(self):
        for profile in PROFILES.values():
            layouts = [(v['fields'], v['header_bytes']) for v in profile.get('variants', [])]
            if profile['pdu_kind'] == 'status':
                layouts += [(profile['fields'], profile['header_bytes'])]
                layouts += [(v['fields'], v['bytes']) for v in profile['nacks']['variants']]
            for fields, length in layouts:
                with self.subTest(profile=profile['id'], fields=fields):
                    covered = []
                    for field in fields:
                        self.assertGreater(field['bit_width'], 0)
                        covered.extend(range(field['bit_offset'], field['bit_offset']+field['bit_width']))
                        if field['kind'] == 'reserved':
                            self.assertEqual(field['receiver_rule'], 'ignore')
                            self.assertEqual(field['transmit_value'], 0)
                    self.assertEqual(sorted(covered), list(range(length * 8)))

    def test_all_si_header_lengths_and_sn_presence(self):
        expected = {'um6':[1,1,3,3], 'um12':[1,2,4,4], 'am_data12':[2,2,4,4], 'am_data18':[3,3,5,5]}
        for profile_id, lengths in expected.items():
            variants = PROFILES[profile_id]['variants']
            self.assertEqual([v['header_bytes'] for v in variants], lengths)
            for si, variant in enumerate(variants):
                names = [f['name'] for f in variant['fields']]
                self.assertEqual('SO' in names, si in (2,3))
                self.assertEqual('SN' in names, not (profile_id.startswith('um') and si == 0))

    def test_golden_data_headers(self):
        vectors = [
            ('um6', '0011', {'SI':0}, 1),
            ('um12', '0080', {'SI':0}, 1),
            ('um6', '5f11223344', {'SI':1,'SN':31}, 1),
            ('um6', 'c3010211', {'SI':3,'SN':3,'SO':258}, 3),
            ('um6', '81010211', {'SI':2,'SN':1,'SO':258}, 3),
            ('um12', '400580', {'SI':1,'SN':5}, 2),
            ('um12', 'c005016811', {'SI':3,'SN':5,'SO':360}, 4),
            ('am_data12', '800011', {'D/C':1,'P':0,'SI':0,'SN':0}, 2),
            ('am_data18', '9200ff11', {'D/C':1,'P':0,'SI':1,'SN':131327}, 3),
            ('am_data18', 'b200ff020211', {'D/C':1,'P':0,'SI':3,'SN':131327,'SO':514}, 5),
        ]
        for profile_id, hex_wire, expected, header_bytes in vectors:
            with self.subTest(profile=profile_id, wire=hex_wire):
                values, consumed, _ = inspect_wire(profile_id, bytes.fromhex(hex_wire))
                self.assertEqual(consumed, header_bytes)
                for name, value in expected.items():
                    self.assertEqual(values[name], value)
                for length in range(header_bytes + 1):
                    with self.assertRaises(ValueError):
                        inspect_wire(profile_id, bytes.fromhex(hex_wire)[:length])

    def test_golden_status_chains_and_every_truncated_prefix(self):
        vectors = [
            ('am_status12','081100',2065,[]),
            ('am_status12','0811801110',2065,[{'NACK_SN':273}]),
            ('am_status12','081180111a0311460002000504',2065,
             [{'NACK_SN':273,'E2':0,'E3':1,'NACK_range':3},
              {'NACK_SN':276,'E2':1,'E3':1,'SOstart':2,'SOend':5,'NACK_range':4}]),
            ('am_status18','0e6666d99980',235929,[{'NACK_SN':222822}]),
            ('am_status18','0c4446444468034446580002000504',200977,
             [{'NACK_SN':69905,'E2':0,'E3':1,'NACK_range':3},
              {'NACK_SN':69913,'E2':1,'E3':1,'SOstart':2,'SOend':5,'NACK_range':4}]),
        ]
        for profile_id, hex_wire, ack_sn, expected_nacks in vectors:
            wire = bytes.fromhex(hex_wire)
            with self.subTest(profile=profile_id, wire=hex_wire):
                values, consumed, nacks = inspect_wire(profile_id, wire)
                self.assertEqual(values['ACK_SN'], ack_sn)
                self.assertEqual(consumed, len(wire))
                self.assertEqual(len(nacks), len(expected_nacks))
                for actual, expected in zip(nacks, expected_nacks):
                    for name, value in expected.items():
                        self.assertEqual(actual[name], value)
                for length in range(len(wire)):
                    with self.assertRaises(ValueError):
                        inspect_wire(profile_id, wire[:length])

    def test_semantic_scope_is_explicit(self):
        for profile_id in ('am_status12','am_status18'):
            variants = PROFILES[profile_id]['nacks']['variants']
            self.assertEqual([v['select'] for v in variants], [{'E2':a,'E3':b} for a in (0,1) for b in (0,1)])
            base = 2 if profile_id.endswith('12') else 3
            self.assertEqual([v['bytes'] for v in variants], [base,base+1,base+4,base+5])
        self.assertTrue(any('not a full semantic validator' in n for n in CATALOG['semantic_notes']))


if __name__ == '__main__':
    unittest.main(verbosity=2)
