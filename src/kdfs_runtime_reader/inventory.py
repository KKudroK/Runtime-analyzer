"""Runtime-independent resident ELF inventory and explicit byte residency.

The dynamic-table parser is derived from the project's audited Core-only ELF
extractor. It never opens paths obtained from NT_FILE. Missing tables are kept
as coverage failures; filenames are context, never implementation identities.
"""
from __future__ import annotations

import hashlib
import json
import pathlib
import re
import struct
import time

VERSION = '1.0.0'
DEFAULT_LIMITS = dict(max_modules=512, max_candidates=4096,
    max_symbols_per_module=200000, max_symbols_total=500000,
    max_table_bytes=128 << 20, max_string_table_bytes=32 << 20,
    max_dynamic_bytes=1 << 20, max_note_bytes=1 << 20,
    max_notes_per_module=128, max_symbol_name_bytes=4096,
    max_phdrs=1024, max_phdr_bytes=1 << 20,
    max_threads=4096, stack_bytes=4096, max_stack_bytes=4 << 20,
    max_thread_links=8192, max_context_paths=4096,
    max_executable_regions=1024, executable_region_sample_bytes=32,
    string_bytes=0, string_bytes_per_module=256 << 10,
    max_version_strings_per_module=16, max_string_length=240)
_VERSION_LITERAL = re.compile(rb'[ -~]{0,80}\b\d{1,3}\.\d{1,3}(?:\.\d{1,6})?(?:[-+._a-zA-Z][ -~]{0,70})?')


class InventoryError(ValueError):
    pass


class BudgetExceeded(InventoryError):
    pass


def _limits(value):
    result = dict(DEFAULT_LIMITS)
    for key, val in (value or {}).items():
        if key not in result:
            raise ValueError('Unknown inventory limit: ' + str(key))
        if isinstance(val, bool) or not isinstance(val, int) or val < 0:
            raise ValueError('Inventory limits require nonnegative integers: ' + key)
        result[key] = val
    return result


class _Reader:
    def __init__(self, core, limit):
        self.core, self.limit, self.requested, self.actual, self.calls = core, limit, 0, 0, 0

    def va(self, address, length):
        if address < 0 or length < 0:
            raise InventoryError('negative address or read length')
        if self.requested + length > self.limit:
            raise BudgetExceeded('total_table_read_byte_budget')
        self.requested += length
        self.calls += 1
        raw = self.core.va(address, length)
        if len(raw) != length:
            raise InventoryError('short captured-memory read')
        self.actual += len(raw)
        return raw


def _inside(module, address, length=1):
    return address is not None and any(p['type'] == 1 and
        module['bias'] + p['va'] <= address and
        address + length <= module['bias'] + p['va'] + p['memsz']
        for p in module['phdrs'])


def _stored(core, address, length=1):
    if address is None or length <= 0:
        return False
    if length == 1 and getattr(core, '_range_starts', None) is not None and hasattr(core, '_stored_segment'):
        return core._stored_segment(address) is not None
    cursor, remaining = address, length
    while remaining:
        seg = next((s for s in core.loads if s['va'] <= cursor < s['va'] + s['filesz']), None)
        if seg is None:
            return False
        take = min(remaining, seg['va'] + seg['filesz'] - cursor)
        cursor += take
        remaining -= take
    return True


def _location(core, address, length, kind, raw=None):
    return core.loc(va=address, length=length, kind=kind, raw=raw)


def _parse_module(reader, base, path, limits):
    core = reader.core
    ident = reader.va(base, 16)
    if ident[:4] != b'\x7fELF' or ident[4] not in (1, 2) or ident[5] not in (1, 2):
        raise InventoryError('resident_ELF_header_missing_or_unknown_class_encoding')
    bits, endian = (32 if ident[4] == 1 else 64), ('<' if ident[5] == 1 else '>')
    fmt = endian + ('HHIIIIIHHHHHH' if bits == 32 else 'HHIQQQIHHHHHH')
    raw = ident + reader.va(base + 16, struct.calcsize(fmt))
    typ, machine, version, entry, phoff, _, flags, ehsize, phent, phnum, _, _, _ = struct.unpack_from(fmt, raw, 16)
    phfmt = endian + ('IIIIIIII' if bits == 32 else 'IIQQQQQQ')
    need = struct.calcsize(phfmt)
    if typ not in (2, 3) or version != 1 or ehsize < len(raw) or phent < need:
        raise InventoryError('invalid_resident_ELF_header_fields')
    if not 0 < phnum <= limits['max_phdrs'] or phoff > limits['max_phdr_bytes'] or phent * phnum > limits['max_phdr_bytes']:
        raise InventoryError('program_header_budget_or_extended_count_unsupported')
    phraw = reader.va(base + phoff, phent * phnum)
    phdrs = []
    for index in range(phnum):
        vals = struct.unpack_from(phfmt, phraw, index * phent)
        if bits == 32:
            t, off, va, _, fs, ms, pfl, align = vals
        else:
            t, pfl, off, va, _, fs, ms, align = vals
        if t == 1 and fs > ms:
            raise InventoryError('resident_PT_LOAD_filesz_exceeds_memsz')
        phdrs.append(dict(type=t, flags=pfl, offset=off, va=va, filesz=fs, memsz=ms, align=align))
    zero = next((p for p in phdrs if p['type'] == 1 and p['offset'] == 0 and p['filesz'] >= len(raw)), None)
    if zero is None:
        raise InventoryError('resident_offset_zero_PT_LOAD_missing')
    bias = base - zero['va']
    return dict(base=base, bias=bias, path=path, bits=bits, endian=endian,
        machine=machine, type=typ, entry=bias + entry if entry else 0,
        flags=flags, osabi=ident[7], abi_version=ident[8], phdrs=phdrs,
        build_id=None, build_id_evidence=None,
        header_evidence=_location(core, base, len(raw), 'resident_ELF_header', raw),
        phdr_evidence=_location(core, base + phoff, len(phraw), 'resident_ELF_program_headers', phraw))


def _notes(reader, module, limits):
    notes, errors = [], []
    for ph in module['phdrs']:
        if ph['type'] != 4 or not ph['filesz']:
            continue
        if ph['filesz'] > limits['max_note_bytes']:
            errors.append('note_segment_byte_budget')
            continue
        address = module['bias'] + ph['va']
        try:
            raw = reader.va(address, ph['filesz'])
            cursor = 0
            while cursor + 12 <= len(raw):
                if len(notes) >= limits['max_notes_per_module']:
                    errors.append('note_count_budget')
                    break
                namesz, descsz, kind = struct.unpack_from(module['endian'] + 'III', raw, cursor)
                nameat = cursor + 12
                descat = nameat + ((namesz + 3) & ~3)
                end = descat + ((descsz + 3) & ~3)
                if end > len(raw):
                    errors.append('truncated_or_malformed_ELF_note')
                    break
                owner, payload = raw[nameat:nameat + namesz].rstrip(b'\0'), raw[descat:descat + descsz]
                note = dict(owner=owner.decode('ascii', 'replace'), type=kind, size=descsz,
                    descriptor_sha256=hashlib.sha256(payload).hexdigest(),
                    evidence=[_location(reader.core, address + descat, descsz, 'resident_ELF_note_descriptor', payload)])
                if owner == b'GNU' and kind == 3 and payload:
                    note['build_id'] = payload.hex()
                    if module['build_id'] is not None and module['build_id'] != note['build_id']:
                        errors.append('conflicting_GNU_build_ID_notes')
                    else:
                        module['build_id'] = note['build_id']
                        module['build_id_evidence'] = note['evidence'][0]
                elif owner == b'GNU' and kind == 1 and len(payload) == 16:
                    osid, a, b, c = struct.unpack(module['endian'] + 'IIII', payload)
                    note['required_OS_ABI'] = dict(os_id=osid, major=a, minor=b, patch=c)
                # Unknown schemas are retained as typed raw note prefixes plus
                # complete hashes/provenance, never interpreted as runtimes.
                note['descriptor_prefix_hex'] = payload[:128].hex()
                notes.append(note)
                cursor = end
            if cursor < len(raw) and len(raw) - cursor < 12 and any(raw[cursor:]):
                errors.append('trailing_incomplete_ELF_note')
        except (ValueError, OSError, struct.error) as exc:
            errors.append(str(exc))
    return notes, errors


def _pointer(reader, module, value, length=1):
    # DT_* pointers in a loaded image may already have been relocated by the
    # loader. Prefer an owning-module absolute address, otherwise apply bias.
    for address in dict.fromkeys((value, module['bias'] + value)):
        if _inside(module, address, length) and _stored(reader.core, address, length):
            return address
    raise InventoryError('dynamic_pointer_not_stored_in_owning_module')


def _count_symbols(reader, module, tags, symtab, strtab, limit):
    endian, word = module['endian'], module['bits'] // 8
    if 4 in tags:
        table = _pointer(reader, module, tags[4], 8)
        buckets, count = struct.unpack(endian + 'II', reader.va(table, 8))
        return count, 'DT_HASH_nchain', count <= limit
    if 0x6ffffef5 in tags:
        table = _pointer(reader, module, tags[0x6ffffef5], 16)
        buckets, first, bloom, _ = struct.unpack(endian + 'IIII', reader.va(table, 16))
        if buckets > limit or bloom > limit or first > limit:
            raise InventoryError('GNU_hash_header_symbol_budget')
        bucketat = table + 16 + bloom * word
        vals = struct.unpack(endian + 'I' * buckets, reader.va(bucketat, buckets * 4)) if buckets else ()
        highest = max(vals, default=0)
        if highest < first:
            return first, 'DT_GNU_HASH_empty_buckets', True
        if highest >= limit:
            return highest + 1, 'DT_GNU_HASH_bucket_lower_bound', False
        chain = bucketat + buckets * 4
        # Scan a bounded contiguous chunk rather than issuing a read per word.
        cursor = highest
        while cursor < limit:
            address = chain + (cursor - first) * 4
            storedseg = next((s for s in reader.core.loads if s['va'] <= address < s['va'] + s['filesz']), None)
            if storedseg is None:
                raise InventoryError('GNU_hash_chain_uncaptured')
            take = min(4096, limit - cursor, (storedseg['va'] + storedseg['filesz'] - address) // 4)
            if not take:
                raise InventoryError('GNU_hash_chain_truncated_word')
            data = reader.va(address, take * 4)
            for (value,) in struct.iter_unpack(endian + 'I', data):
                cursor += 1
                if value & 1:
                    return cursor, 'DT_GNU_HASH_last_bucket_chain', True
        return limit, 'DT_GNU_HASH_chain_budget_lower_bound', False
    # Adjacency alone is not a reliable symbol count. An absent hash produces
    # an explicit unknown instead of parsing arbitrary alignment bytes as syms.
    raise InventoryError('symbol_count_unknown_no_DT_HASH_or_DT_GNU_HASH')


def _dynamic(reader, module, limits, remaining_symbols):
    result = dict(status='no_PT_DYNAMIC', symbols=[], soname=None, needed=[],
        symbol_count_available=None, symbol_count_method=None, symbol_count_complete=False,
        table_evidence=[], reasons=[])
    dynamic = next((p for p in module['phdrs'] if p['type'] == 2), None)
    if dynamic is None:
        return result
    entrysize = 8 if module['bits'] == 32 else 16
    address = module['bias'] + dynamic['va']
    take = min(dynamic['filesz'], limits['max_dynamic_bytes'])
    if take < dynamic['filesz']:
        result['reasons'].append('dynamic_segment_byte_budget')
    try:
        raw = reader.va(address, take)
        tags, needed, terminated = {}, [], False
        fmt = module['endian'] + ('iI' if module['bits'] == 32 else 'qQ')
        for at in range(0, len(raw) - entrysize + 1, entrysize):
            tag, value = struct.unpack_from(fmt, raw, at)
            if tag == 0:
                terminated = True
                break
            if tag == 1:
                needed.append(value)
            tags[tag] = value
        result['table_evidence'].append(_location(reader.core, address, len(raw), 'resident_PT_DYNAMIC', raw))
        if not terminated:
            raise InventoryError('DT_NULL_missing_or_dynamic_segment_truncated')
        if 5 not in tags or 10 not in tags:
            raise InventoryError('dynamic_string_table_tags_missing')
        if tags[10] > limits['max_string_table_bytes']:
            raise InventoryError('dynamic_string_table_byte_budget')
        strtab = _pointer(reader, module, tags[5], tags[10])
        strings = reader.va(strtab, tags[10])
        result['table_evidence'].append(_location(reader.core, strtab, len(strings), 'resident_dynamic_string_table', strings))

        def string(offset):
            if not 0 <= offset < len(strings):
                raise InventoryError('dynamic_string_offset_outside_table')
            end = strings.find(b'\0', offset)
            if end < 0 or end - offset > limits['max_symbol_name_bytes']:
                raise InventoryError('dynamic_string_unterminated')
            return strings[offset:end].decode('utf-8', 'replace'), end

        for offset in needed:
            name, end = string(offset)
            result['needed'].append(dict(name=name, evidence=[_location(reader.core, strtab + offset, end - offset + 1, 'DT_NEEDED_name')]))
        if 14 in tags:
            name, end = string(tags[14])
            result['soname'] = name
            result['soname_evidence'] = [_location(reader.core, strtab + tags[14], end - tags[14] + 1, 'DT_SONAME_name')]
        if not all(tag in tags for tag in (6, 11)):
            raise InventoryError('dynamic_symbol_table_tags_missing')
        symsize = 16 if module['bits'] == 32 else 24
        if tags[11] != symsize:
            raise InventoryError('unsupported_DT_SYMENT_size')
        symtab = _pointer(reader, module, tags[6], symsize)
        cap = min(limits['max_symbols_per_module'], remaining_symbols)
        if cap <= 0:
            raise BudgetExceeded('total_symbol_count_budget')
        count, method, complete = _count_symbols(reader, module, tags, symtab, strtab, cap)
        result.update(symbol_count_available=count, symbol_count_method=method, symbol_count_complete=complete)
        parsecount = min(count, cap)
        if count > cap or not complete:
            result['reasons'].append('symbol_count_budget_truncated')
        if not _inside(module, symtab, parsecount * symsize):
            raise InventoryError('dynamic_symbol_table_escapes_owning_module')
        records = reader.va(symtab, parsecount * symsize)
        result['table_evidence'].append(_location(reader.core, symtab, len(records), 'resident_dynamic_symbol_table', records))
        malformed = 0
        for index in range(parsecount):
            at = index * symsize
            if module['bits'] == 32:
                nameoff, value, size, info, other, section = struct.unpack_from(module['endian'] + 'IIIBBH', records, at)
            else:
                nameoff, info, other, section, value, size = struct.unpack_from(module['endian'] + 'IBBHQQ', records, at)
            if not nameoff:
                continue
            try:
                name, end = string(nameoff)
            except InventoryError:
                malformed += 1
                continue
            stype, binding, defined = info & 15, info >> 4, section != 0
            if stype == 6:
                resolved, semantics = None, 'TLS_offset_not_process_virtual_address'
            elif section == 0:
                resolved, semantics = None, 'undefined_import_not_resident_definition'
            elif section == 0xfff1:
                resolved, semantics = value, 'SHN_ABS_absolute_value'
            elif section >= 0xff00:
                resolved, semantics = None, 'special_or_extended_section_requires_additional_resolution'
            else:
                resolved, semantics = module['bias'] + value, 'load_bias_plus_st_value'
            evidence = [_location(reader.core, symtab + at, symsize, 'ELF_dynamic_symbol_record'),
                        _location(reader.core, strtab + nameoff, end - nameoff + 1, 'ELF_dynamic_symbol_name')]
            result['symbols'].append(dict(name=name, defined=defined, address=resolved,
                value=value, size=size, symbol_type=stype, binding=binding,
                visibility=other & 3, section_index=section, section=section,
                address_semantics=semantics, address_in_module=_inside(module, resolved),
                stored=_stored(reader.core, resolved), evidence=evidence))
        if malformed:
            result['reasons'].append('malformed_symbol_names_skipped:' + str(malformed))
        result['status'] = 'partial' if result['reasons'] else 'complete'
    except (ValueError, OSError, struct.error) as exc:
        result['reasons'].append(str(exc))
        result['status'] = 'partial' if result['soname'] or result['needed'] or result['symbols'] else 'unavailable'
    return result


def _module_strings(reader, module, limits, remaining):
    values, examined = [], 0
    budget = min(remaining, limits['string_bytes_per_module'])
    if budget <= 0 or limits['max_version_strings_per_module'] == 0:
        return dict(status='disabled_or_budget_exhausted', bytes_examined=0, values=[])
    seen = set()
    # Only bytes belonging to PT_LOADs of this resident image, never a global
    # heap grep. Literals are unclassified candidates, not version assertions.
    for ph in module['phdrs']:
        if ph['type'] != 1:
            continue
        left, cursor = min(ph['filesz'], budget - examined), module['bias'] + ph['va']
        while left > 0:
            count = min(left, 64 << 10)
            try:
                raw = reader.va(cursor, count)
            except (ValueError, OSError):
                break
            for match in _VERSION_LITERAL.finditer(raw):
                literal = match.group(0)[:limits['max_string_length']].decode('ascii')
                if literal not in seen:
                    seen.add(literal)
                    values.append(dict(value=literal, address=cursor + match.start(),
                        evidence=[_location(reader.core, cursor + match.start(), len(literal), 'unclassified_module_version_like_literal')]))
                if len(values) >= limits['max_version_strings_per_module']:
                    return dict(status='candidate_count_budget', bytes_examined=examined + count, values=values)
            examined += count
            cursor += count
            left -= count
    return dict(status='bounded_scan', bytes_examined=examined, values=values,
        semantics='Version-like syntax only; owner implementation and version meaning are unknown')


def _thread_links(core, modules, limits):
    links, skipped, examined = [], [], 0

    def owning(address):
        return [m for m in modules if _inside(m, address)]

    for thread in core.threads[:limits['max_threads']]:
        regs = thread.get('registers', {})
        pc, sp = regs.get('rip', regs.get('pc', regs.get('eip'))), regs.get('rsp', regs.get('sp', regs.get('esp')))
        for module in owning(pc):
            links.append(dict(kind='PC_in_resident_module', tid=thread['tid'], address=pc,
                module_base=module['base'], module_path=module.get('path'),
                evidence=[thread.get('evidence'), module['header_evidence']],
                semantics='Address ownership only; not proof of runtime initialization'))
        if sp is None or examined >= limits['max_stack_bytes'] or len(links) >= limits['max_thread_links']:
            continue
        count = min(limits['stack_bytes'], limits['max_stack_bytes'] - examined)
        # Read only the captured prefix instead of failing an otherwise useful
        # stack because its requested tail is absent from the dump.
        seg = next((s for s in core.loads if s['va'] <= sp < s['va'] + s['filesz']), None)
        if seg is None:
            skipped.append(dict(tid=thread['tid'], reason='stack_pointer_not_captured'))
            continue
        count = min(count, seg['va'] + seg['filesz'] - sp)
        try:
            raw = core.va(sp, count)
        except (ValueError, OSError) as exc:
            skipped.append(dict(tid=thread['tid'], reason=str(exc)))
            continue
        examined += len(raw)
        groups = {}
        for at in range(0, len(raw) - core.word + 1, core.word):
            value = struct.unpack_from(core.wfmt, raw, at)[0]
            for module in owning(value):
                entry = groups.setdefault(module['base'], dict(kind='stack_word_points_to_resident_module',
                    tid=thread['tid'], module_base=module['base'], module_path=module.get('path'),
                    count=0, samples=[], semantics='Heuristic pointer scan; no stack unwinding or runtime verification'))
                entry['count'] += 1
                if len(entry['samples']) < 4:
                    entry['samples'].append(dict(address=value, evidence=[_location(core, sp + at, core.word, 'captured_stack_word')]))
        for entry in groups.values():
            if len(links) >= limits['max_thread_links']:
                break
            links.append(entry)
    return dict(links=links[:limits['max_thread_links']], stack_bytes_examined=examined,
        threads_examined=min(len(core.threads), limits['max_threads']), unavailable=skipped,
        limited=len(core.threads) > limits['max_threads'] or len(links) >= limits['max_thread_links'])


def _manifest_context(manifest, core):
    if manifest is None:
        return dict(status='not_supplied')
    source = None
    try:
        if isinstance(manifest, dict):
            document = manifest
        else:
            path = pathlib.Path(manifest).resolve()
            source = str(path)
            if path.stat().st_size > 8 << 20:
                raise InventoryError('manifest_size_budget')
            document = json.loads(path.read_text(encoding='utf-8-sig'))
        if not isinstance(document, dict) or document.get('tool') != 'PodDump':
            raise InventoryError('not_a_PodDump_collector_manifest')
        # No arbitrary fixture/context/truth keys are traversed. A manifest is
        # source/capture context, not a runtime declaration or semantic oracle.
        safe = {k: document[k] for k in ('tool', 'version', 'schema', 'status', 'collection_policy', 'atomicity', 'boot_id', 'node') if k in document}
        return dict(status='collector_context_only', source=source, context=safe,
            semantics='Manifest does not establish implementation identity')
    except (ValueError, OSError) as exc:
        return dict(status='unavailable', source=source, reason=str(exc))


def _mapping_rows(core, base, path, phdrs=None, bias=0):
    """Associate captured file-map records without treating their names as truth."""
    rows = []
    for row in core.mappings:
        if row.get('path') != path:
            continue
        if phdrs:
            belongs = any(p['type'] == 1 and max(row['start'], bias + p['va']) <
                          min(row['end'], bias + p['va'] + p['memsz']) for p in phdrs)
        else:
            belongs = row['start'] == base or (row['file_offset'] != 0 and row['start'] >= base)
        if belongs:
            rows.append(row)
    return rows


def _union(ranges):
    result = []
    for start, end in sorted((a, b) for a, b in ranges if a < b):
        if result and start <= result[-1][1]:
            result[-1] = (result[-1][0], max(end, result[-1][1]))
        else:
            result.append((start, end))
    return result


def _residency(core, module, mappings, header_stored, symbols_stored):
    phdrs = module.get('phdrs', [])
    if phdrs:
        code_ranges = [(module['bias'] + p['va'], module['bias'] + p['va'] + p['memsz'])
                       for p in phdrs if p['type'] == 1 and p['flags'] & 1]
        basis = 'resident_ELF_executable_PT_LOAD'
    else:
        code_ranges = [(max(m['start'], s['va']), min(m['end'], s['va'] + s['memsz']))
                       for m in mappings for s in core.loads if s['flags'] & 1]
        basis = 'NT_FILE_intersection_with_executable_Core_PT_LOAD'
    code_ranges = _union(code_ranges)
    total = sum(end - start for start, end in code_ranges)
    stored = sum(b - a for start, end in code_ranges for a, b in core.stored_intersections(start, end))
    stage = ('code' if stored else 'symbol_table' if symbols_stored else
             'header' if header_stored else 'path')
    return dict(stage=stage, header_stored=header_stored, symbols_stored=symbols_stored,
                code_stored_bytes=stored, code_total_bytes=total,
                code_ratio=stored / total if total else None,
                code_ranges=[dict(start=a, end=b) for a, b in code_ranges], code_range_basis=basis,
                code_complete=bool(total and stored == total),
                stage_semantics='highest observed component; inspect independent flags, not an all-components guarantee')


def _path_record(core, base, path, reason, reader=None):
    """Preserve a named mapping even when its original ELF tables are absent."""
    record = dict(base=base, bias=None, path=path, bits=None, endian=None, machine=None,
                  type=None, phdrs=[], build_id=None, build_id_evidence=None,
                  notes=[], symbols=[], soname=None, needed=[], dynamic_status='unavailable',
                  dynamic=dict(status='unavailable', reasons=[reason], table_evidence=[]),
                  status='partial', reasons=[reason], evidence=[], header_evidence=None,
                  version_like_strings=dict(status='not_read', values=[], bytes_examined=0))
    header_stored = False
    try:
        read = reader.va if reader is not None else core.va
        ident = read(base, 16)
        if ident[:4] == b'\x7fELF' and ident[4] in (1, 2) and ident[5] in (1, 2):
            bits = 32 if ident[4] == 1 else 64
            endian = '<' if ident[5] == 1 else '>'
            size = 52 if bits == 32 else 64
            raw = read(base, size)
            typ, machine = struct.unpack_from(endian + 'HH', raw, 16)
            if typ in (2, 3):
                header_stored = True
                record.update(bits=bits, endian=endian, machine=machine, type=typ,
                              header_evidence=core.loc(va=base, length=size, raw=raw, kind='resident_ELF_header'))
                record['evidence'].append(record['header_evidence'])
    except (ValueError, OSError, struct.error):
        pass
    mappings = _mapping_rows(core, base, path)
    record['mappings'] = mappings
    record['evidence'].extend(m['evidence'] for m in mappings if m.get('evidence'))
    record['residency'] = _residency(core, record, mappings, header_stored, False)
    return record


def _mapping_signals(module):
    path = (module.get('path') or '').lower()
    signals = []
    if 'memfd:' in path:
        signals.append(dict(kind='memfd_mapping', semantics='mapping-name observation, not proof of maliciousness'))
    if '(deleted)' in path:
        signals.append(dict(kind='deleted_mapping', semantics='mapping-name observation, not proof of maliciousness'))
    return signals


def _subtract_interval(start, end, excluded):
    cursor = start
    for left, right in excluded:
        if right <= cursor:
            continue
        if left >= end:
            break
        if left > cursor:
            yield cursor, min(left, end)
        cursor = max(cursor, right)
        if cursor >= end:
            return
    if cursor < end:
        yield cursor, end


def _executable_regions(core, modules, caps):
    """Preserve opaque executable ranges separately from parsed ELF modules."""
    owned = _union((m['bias'] + p['va'], m['bias'] + p['va'] + p['memsz'])
                   for m in modules if m.get('phdrs')
                   for p in m['phdrs'] if p['type'] == 1)
    candidates, memory_ranges, stored_ranges = [], [], []
    for segment in core.loads:
        if not segment['flags'] & 1:
            continue
        for start, end in _subtract_interval(segment['va'], segment['va'] + segment['memsz'], owned):
            memory_ranges.append((start, end))
            stored_start = max(start, segment['va'])
            stored_end = min(end, segment['va'] + segment['filesz'])
            if stored_start >= stored_end:
                continue
            stored_ranges.append((stored_start, stored_end))
            relevant = [m for m in core.mappings if max(start, m['start']) < min(end, m['end'])]
            boundaries = sorted({start, end} | {max(start, m['start']) for m in relevant} |
                                {min(end, m['end']) for m in relevant})
            for left, right in zip(boundaries, boundaries[1:]):
                captured_start, captured_end = max(left, stored_start), min(right, stored_end)
                if captured_start >= captured_end:
                    continue
                matching = [m for m in relevant if m['start'] <= left and right <= m['end']]
                paths = sorted({m['path'] for m in matching if m.get('path')})
                candidates.append((left, right, captured_start, captured_end, segment, matching, paths))
    regions = []
    for left, right, captured_start, captured_end, segment, mappings, paths in candidates[:caps['max_executable_regions']]:
        path = paths[0] if len(paths) == 1 else None
        amount = min(captured_end - captured_start, caps['executable_region_sample_bytes'])
        raw = core.va(captured_start, amount) if amount else b''
        evidence = [core.loc(va=captured_start, length=amount, raw=raw, kind='unassigned_executable_bytes')]
        evidence.extend(m['evidence'] for m in mappings if m.get('evidence'))
        regions.append(dict(id=f'executable_region:{left:x}:{right:x}', base=left, end=right,
                            stored_start=captured_start, stored_end=captured_end,
                            stored_bytes=captured_end - captured_start, memory_bytes=right - left,
                            ratio=(captured_end - captured_start) / (right - left), path=path,
                            mapping_path_candidates=paths, mapping_ambiguous=len(paths) > 1,
                            kind='file_backed_executable_without_header' if paths else 'anonymous_executable',
                            recovered_elf_module=False, flags=segment['flags'],
                            evidence=evidence, signals=_mapping_signals(dict(path=path)),
                            next=['native_analysis'],
                            semantics='captured executable mapping outside recoverable ELF modules; not a maliciousness verdict'))
    coverage = dict(executable_regions=len(regions), executable_region_candidates=len(candidates),
                    executable_regions_limited=len(candidates) > caps['max_executable_regions'],
                    unassigned_executable_memory_bytes=sum(b-a for a,b in _union(memory_ranges)),
                    unassigned_executable_stored_bytes=sum(b-a for a,b in _union(stored_ranges)),
                    executable_region_sample_byte_limit=caps['executable_region_sample_bytes'])
    return regions, coverage


def collect_inventory(core, manifest=None, limits=None):
    """Collect U1 module evidence, including NT_FILE entries with missing bytes.

    Output modules are plain dictionaries. ``symbols`` contains every recoverable
    named dynamic symbol within budgets, not a runtime-filtered list. ``residency``
    separates the path, ELF header, dynamic tables, and captured executable bytes.
    """
    started = time.perf_counter()
    caps = _limits(limits)
    before_bytes, before_calls = core.bytes_read, core.calls
    reader = _Reader(core, caps['max_table_bytes'])
    starts = {m['start']: m.get('path') for m in core.mappings if m['file_offset'] == 0}
    represented = {path for path in starts.values()}
    # When no offset-zero mapping survives, keep the first mapping as a named
    # partial candidate. Its start is not asserted to be the original ELF base.
    for mapping in core.mappings:
        if mapping.get('path') not in represented:
            starts.setdefault(mapping['start'], mapping.get('path'))
            represented.add(mapping.get('path'))
    for segment in core.loads:
        starts.setdefault(segment['va'], None)
    modules, unavailable, remaining = [], [], caps['max_symbols_total']
    used_strings, limited = 0, []
    if len(starts) > caps['max_candidates']:
        limited.append('module_candidate_count_budget')
    for base, path in sorted(starts.items())[:caps['max_candidates']]:
        if len(modules) >= caps['max_modules']:
            limited.append('module_count_budget')
            break
        try:
            module = _parse_module(reader, base, path, caps)
        except (ValueError, OSError, struct.error) as exc:
            reason = str(exc)
            if isinstance(exc, BudgetExceeded):
                limited.append(reason)
            if path is not None:
                unavailable.append(dict(base=base, path=path, reason=reason))
                modules.append(_path_record(core, base, path, reason, reader))
            # Anonymous non-ELF segment starts are expected, not modules.
            continue
        notes, errors = _notes(reader, module, caps)
        dynamic = _dynamic(reader, module, caps, remaining)
        remaining -= len(dynamic['symbols'])
        strings = _module_strings(reader, module, caps, caps['string_bytes'] - used_strings)
        used_strings += strings['bytes_examined']
        entry = dict(module, notes=notes, note_reasons=errors,
                     symbols=dynamic['symbols'], dynamic_status=dynamic['status'],
                     dynamic={key: value for key, value in dynamic.items() if key != 'symbols'},
                     soname=dynamic['soname'], needed=dynamic['needed'], version_like_strings=strings,
                     status='partial' if errors or dynamic['status'] in ('partial', 'unavailable') else 'complete',
                     evidence=[module['header_evidence'], module['phdr_evidence']])
        entry['mappings'] = _mapping_rows(core, base, path, module['phdrs'], module['bias'])
        table_kinds = {item['kind'] for item in dynamic['table_evidence']}
        tables_stored = {'resident_dynamic_symbol_table', 'resident_dynamic_string_table'} <= table_kinds
        entry['residency'] = _residency(core, entry, entry['mappings'], True, tables_stored)
        modules.append(entry)
    for module in modules:
        module['id'] = f"module:{module['base']:x}"
        module['signals'] = _mapping_signals(module)
        module['symbol_count'] = len(module['symbols'])
        module['defined_symbol_count'] = sum(s['defined'] for s in module['symbols'])
        module['defined_function_symbols'] = sum(s['defined'] and s['symbol_type'] == 2 for s in module['symbols'])
    resident = [module for module in modules if module.get('phdrs')]
    core.modules = resident
    thread_links = _thread_links(core, resident, caps)
    executable_regions, region_coverage = _executable_regions(core, modules, caps)
    coverage = dict(candidate_starts=len(starts), modules=len(modules), recovered_modules=len(resident),
                    path_only_modules=sum(m['residency']['stage'] == 'path' for m in modules),
                    modules_without_header=sum(not m['residency']['header_stored'] for m in modules),
                    symbols=sum(len(m['symbols']) for m in modules),
                    defined_symbols=sum(s['defined'] for m in modules for s in m['symbols']),
                    undefined_symbols=sum(not s['defined'] for m in modules for s in m['symbols']),
                    unavailable_file_candidates=unavailable, limitations=sorted(set(limited)),
                    table_requested_bytes=reader.requested, table_read_bytes=reader.actual,
                    runtime_absence_proven=False,
                    semantics='Missing or budget-limited tables never prove runtime absence')
    coverage.update(region_coverage)
    return dict(version=VERSION, source=str(core.path),
                platform=dict(bits=core.bits, endian=core.endian, machine=core.machine, pointer_size=core.word),
                modules=modules, executable_regions=executable_regions, thread_links=thread_links,
                weak_context=dict(process_notes=core.psinfo,
                                  mapping_paths=core.mappings[:caps['max_context_paths']],
                                  mapping_paths_limited=len(core.mappings) > caps['max_context_paths'],
                                  manifest_context=_manifest_context(manifest, core)),
                coverage=coverage, limits=caps,
                timing=dict(elapsed_ms=(time.perf_counter() - started) * 1000,
                            core_bytes_read=core.bytes_read - before_bytes, core_read_calls=core.calls - before_calls))


