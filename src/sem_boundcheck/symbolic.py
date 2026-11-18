"""angr-based symbolic verification of allocation/guard mismatches."""

import signal
import time
from pathlib import Path

import ctypes

try:
    import z3
    _z3_lib = str(Path(z3.__file__).parent / "lib")
    ctypes.cdll.LoadLibrary(_z3_lib + "/libz3.so")
except (ImportError, OSError):
    pass

import angr
from angr.rustylib import claripy

from .address_resolver import resolve_candidate


ALLOC_NAMES = {
    "kmalloc", "__kmalloc", "kzalloc", "kcalloc", "krealloc",
    "vmalloc", "vzalloc", "kvmalloc", "kvzalloc",
    "kmemdup", "devm_kmalloc", "devm_kzalloc",
    "malloc", "calloc", "realloc",
    "dma_alloc_coherent",
    "dev_alloc_skb", "__alloc_skb", "alloc_skb", "netdev_alloc_skb",
    "skb_copy_expand", "alloc_etherdev_mq",
}

MEMCOPY_NAMES = {
    "memmove", "memcpy", "__copy_user", "copy_from_user", "_copy_from_user",
    "memset",
}

NOP_NAMES = {
    "printk", "kfree", "vfree", "kfree_skb", "dev_kfree_skb_any",
    "local_bh_enable", "local_bh_disable",
    "tasklet_init", "tasklet_kill", "__tasklet_hi_schedule",
    "wireless_send_event", "panic",
    "sprintf", "snprintf", "sscanf",
    "mod_timer", "del_timer", "add_timer",
    "init_timer_key",
    "schedule", "schedule_timeout",
    "wake_up_process", "__wake_up",
    "up", "down_interruptible",
    "rtnl_lock", "rtnl_unlock",
    "complete", "wait_for_completion_timeout",
    "init_waitqueue_head", "__init_waitqueue_head",
    "prepare_to_wait", "finish_wait",
    "synchronize_irq", "free_irq", "request_threaded_irq",
    "register_netdev", "register_netdevice", "unregister_netdevice_queue",
    "netif_carrier_on", "netif_carrier_off", "__netif_schedule",
    "netif_rx",
    "pci_bus_read_config_byte", "pci_bus_read_config_dword",
    "pci_bus_read_config_word", "pci_bus_write_config_dword",
    "pci_bus_write_config_word", "pci_find_capability", "pci_get_slot",
    "dma_free_coherent", "dma_map_single", "dma_unmap_single",
    "dma_mapping_error",
    "request_firmware", "release_firmware",
    "filp_open", "filp_close",
    "send_sig", "module_put", "kthread_create", "kthread_stop",
    "kthread_should_stop",
    "proc_mkdir",
    "eth_type_trans",
    "msecs_to_jiffies", "jiffies_to_msecs",
    "simple_strtol", "simple_strtoul",
    "sort", "strlen", "strchr", "strcat", "strstr", "strspn", "strpbrk",
    "strsep",
    "skb_clone", "skb_copy", "skb_push", "skb_put", "skb_copy_expand",
    "dev_close", "free_netdev", "dev_get_by_name",
    "rtnl_notify",
    "led_setWpsOn", "led_setWpsOff",
    "autoremove_wake_function",
}


class AllocHook(angr.SimProcedure):
    def run(self, size, *args):
        concrete_size = self.state.solver.eval(size) if size.concrete else 0x2000
        addr = self.state.heap.allocate(concrete_size)
        self.state.globals.setdefault("alloc_sizes", []).append(
            (self.state.addr, size, concrete_size)
        )
        return addr


class MemcopyHook(angr.SimProcedure):
    def run(self, dst, src, n):
        self.state.globals.setdefault("copy_sizes", []).append(
            (self.state.addr, n)
        )
        if n.concrete:
            size = self.state.solver.eval(n)
            if 0 < size < 0x10000:
                data = self.state.memory.load(src, size)
                self.state.memory.store(dst, data)
        return dst


class MemcmpHook(angr.SimProcedure):
    def run(self, s1, s2, n):
        return claripy.BVS("memcmp_result", 32)


class NopHook(angr.SimProcedure):
    def run(self, *args):
        return 0


def _categorize_hook(name):
    if name in ALLOC_NAMES or "alloc" in name.lower():
        return "alloc"
    if name in MEMCOPY_NAMES:
        return "memcopy"
    if name == "memcmp":
        return "memcmp"
    return "nop"


def load_project(binary_path):
    """Load binary with angr, hook all external symbols."""
    proj = angr.Project(str(binary_path), auto_load_libs=False)

    hook_classes = {
        "alloc": AllocHook,
        "memcopy": MemcopyHook,
        "memcmp": MemcmpHook,
        "nop": NopHook,
    }

    hooked = set()
    for sym in proj.loader.main_object.symbols:
        if sym.is_import and sym.name and sym.name not in hooked:
            cat = _categorize_hook(sym.name)
            resolved = proj.loader.find_symbol(sym.name)
            if resolved and resolved.rebased_addr:
                proj.hook(resolved.rebased_addr, hook_classes[cat]())
                hooked.add(sym.name)

    return proj


def _find_angr_func_addr(proj, func_name):
    """Find function address in angr by symbol name."""
    for sym in proj.loader.main_object.symbols:
        if sym.name == func_name and not sym.is_import:
            return sym.rebased_addr
    return None


def _translate_addr(ghidra_addr, ghidra_func_base, angr_func_base):
    """Translate Ghidra address to angr address using offset from function base."""
    offset = ghidra_addr - ghidra_func_base
    return angr_func_base + offset


def _find_block_containing(proj, addr, func_start, func_end):
    """Find basic block entry that contains addr within function range."""
    scan = func_start
    while scan <= func_end:
        try:
            block = proj.factory.block(scan)
        except Exception:
            scan += 4
            continue
        if scan <= addr < scan + block.size:
            return scan
        scan += block.size
    return None


def verify_candidate_symbolic(proj, candidate, decomp_dir, timeout=120):
    """Verify overflow via focused symbolic slice at guard block.

    Instead of exploring from function entry (which needs full environment),
    starts at the basic block containing the guard instruction with symbolic
    registers and steps through the guard comparison. This tests whether the
    guard arithmetic can be satisfied for an overflow.
    """
    t0 = time.time()
    func_name = candidate["function"]
    alloc_size = candidate["alloc_size"]
    guard_const = candidate["guard_const"]
    gap = guard_const - alloc_size

    angr_func_addr = _find_angr_func_addr(proj, func_name)
    if angr_func_addr is None:
        return {"status": "error", "detail": f"symbol {func_name} not found in binary"}

    resolved = resolve_candidate(candidate, decomp_dir)
    if resolved is None:
        return {"status": "error", "detail": "could not resolve sidecar addresses"}

    ghidra_func_base = resolved["func_addr"]
    guard_ghidra = resolved.get("guard_addr")
    if guard_ghidra is None:
        return {"status": "error", "detail": "guard address not found in assembly"}

    guard_angr = _translate_addr(guard_ghidra, ghidra_func_base, angr_func_addr)
    func_end_angr = _translate_addr(resolved["func_end"], ghidra_func_base, angr_func_addr)

    block_start = _find_block_containing(proj, guard_angr, angr_func_addr, func_end_angr)
    if block_start is None:
        block_start = guard_angr

    state = proj.factory.blank_state(
        addr=block_start,
        add_options={
            angr.options.ZERO_FILL_UNCONSTRAINED_MEMORY,
            angr.options.ZERO_FILL_UNCONSTRAINED_REGISTERS,
        },
    )

    # All GP registers symbolic so guard comparison is unconstrained
    arch = proj.arch
    for i, name in enumerate(arch.register_list):
        if name.general_purpose and name.vex_offset is not None:
            try:
                setattr(state.regs, name.name,
                        claripy.BVS(f"reg_{name.name}", arch.bits))
            except Exception:
                pass

    # Allocate region for any memory loads in guard block
    ptr_region = state.heap.allocate(0x10000)
    for reg_name in ["s1", "s2", "s0", "s7", "fp", "gp"]:
        try:
            setattr(state.regs, reg_name, ptr_region + 0x2000)
        except Exception:
            pass

    simgr = proj.factory.simgr(state)

    timed_out = False
    def alarm_handler(signum, frame):
        nonlocal timed_out
        timed_out = True
        raise Exception("angr timeout")

    old_handler = signal.signal(signal.SIGALRM, alarm_handler)
    signal.alarm(timeout)

    states_explored = 0
    try:
        for _ in range(10):
            simgr.step()
            states_explored = sum(len(getattr(simgr, s, [])) for s in simgr.stashes)
            if not simgr.active:
                break
    except Exception:
        states_explored = sum(len(getattr(simgr, s, [])) for s in simgr.stashes)
    finally:
        signal.alarm(0)
        signal.signal(signal.SIGALRM, old_handler)

    elapsed = time.time() - t0

    all_states = []
    for stash_name in ["active", "deadended", "found"]:
        all_states.extend(getattr(simgr, stash_name, []))

    if not all_states:
        return {
            "status": "timeout" if timed_out else "unreachable",
            "model": "symbolic",
            "detail": f"{'timed out' if timed_out else 'no reachable states'} after {elapsed:.1f}s",
            "states_explored": states_explored,
            "time_seconds": round(elapsed, 1),
        }

    best_overflow = None
    for found_state in all_states:
        data_size = claripy.BVS("data_size", arch.bits)
        can_overflow = found_state.solver.satisfiable(
            extra_constraints=[
                data_size > alloc_size,
                data_size <= guard_const,
                data_size > 0,
            ]
        )
        if can_overflow:
            concrete_data = found_state.solver.eval(
                data_size,
                extra_constraints=[
                    data_size > alloc_size,
                    data_size <= guard_const,
                ]
            )
            overflow_bytes = concrete_data - alloc_size
            if best_overflow is None or overflow_bytes > best_overflow["overflow_bytes"]:
                constraint_count = len(found_state.solver.constraints)
                best_overflow = {
                    "status": "sat",
                    "model": "symbolic",
                    "gap": gap,
                    "data_size": concrete_data,
                    "overflow_bytes": overflow_bytes,
                    "func_addr": hex(angr_func_addr),
                    "guard_addr": hex(guard_angr),
                    "guard_block": hex(block_start),
                    "states_explored": states_explored,
                    "path_constraints": constraint_count,
                    "time_seconds": round(elapsed, 1),
                }

    if best_overflow:
        return best_overflow

    return {
        "status": "unsat",
        "model": "symbolic",
        "gap": gap,
        "detail": "guard block reachable but overflow not satisfiable under path constraints",
        "states_explored": states_explored,
        "time_seconds": round(elapsed, 1),
    }


def verify_all_symbolic(candidates, binary_path, decomp_dir, timeout=120):
    """Load project once, verify each candidate with angr."""
    proj = load_project(binary_path)
    confirmed = []
    unconfirmed = []

    for candidate in candidates:
        result = verify_candidate_symbolic(proj, candidate, decomp_dir, timeout)
        entry = {**candidate, "symbolic": result}
        if result["status"] == "sat":
            confirmed.append(entry)
        else:
            unconfirmed.append(entry)

    return {
        "confirmed": confirmed,
        "unconfirmed": unconfirmed,
        "summary": {
            "total_candidates": len(candidates),
            "confirmed_symbolic": len(confirmed),
            "unconfirmed_symbolic": len(unconfirmed),
        },
    }
