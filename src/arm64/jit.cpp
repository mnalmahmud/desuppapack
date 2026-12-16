#include "berberis/assembler/machine_code.h"
#include "berberis/assembler/x86_64.h"
#include "berberis/base/scoped_errno.h"
#include "berberis/base/tracing.h"
#include "berberis/code_gen_lib/code_gen_lib.h"
#include "berberis/guest_state/guest_state.h"
#include "berberis/lite_translator/lite_translate_region.h"
#include "berberis/runtime_library/runtime_library.h"
#include "berberis/runtime_primitives/platform.h"
#include <algorithm>
#include <array>
#include <atomic>
#include <cstring>
#include <memory>
#include <mutex>
#include <sys/mman.h>
#include <utility>

namespace berberis {
int Tracing::fd_ = -1;
bool IsConfigFlagSet(ConfigFlag) { return false; }
using Asm = x86_64::Assembler;
// The static PIE and anonymous code mappings may be more than 2 GiB apart.
void EmitExitGeneratedCode(Asm *as, Asm::Register target) {
  if (target != as->rax)
    as->Movq(as->rax, target);
  as->Movq(as->rcx,
           reinterpret_cast<uintptr_t>(berberis_entry_ExitGeneratedCode));
  as->Jmp(as->rcx);
}
namespace {
const auto cold = AsHostCode(berberis_entry_ExitGeneratedCode);
// Generated x86_64 code reads these aligned pointers with ordinary MOVs.
// Publication uses a release store and x86 provides acquire ordering on loads.
using Entry = std::atomic<HostCode>;
static_assert(Entry::is_always_lock_free && sizeof(Entry) == 8);
// Each worker retains a single immutable decoder until exit. One cache shared
// by all guest threads, indexed by aligned PC in its read-only text segment.
GuestAddr first, limit;
std::unique_ptr<Entry[]> entries;
std::unique_ptr<std::atomic<unsigned char>[]> hits;
std::mutex compiler;
// Accessed only under the compiler lock. Avoid retrying denied executable
// mappings for every hot guest address.
bool executable_memory = true;

} // namespace

void EmitDirectDispatch(Asm *as, GuestAddr pc, bool) {
  if (pc < first || pc >= limit || (pc & 3)) {
    as->Movq(as->rax, pc);
    return EmitExitGeneratedCode(as, as->rax);
  }
  // Already published blocks live until worker exit. For cold destinations,
  // load the current entry on each jump so later compilation takes effect.
  auto &entry = entries[(pc - first) / 4];
  auto code = entry.load(std::memory_order_acquire);
  if (code == cold) {
    // Only the exit stub needs the guest PC in rax.
    as->Movq(as->rax, pc);
    as->Movq(as->rcx, reinterpret_cast<uintptr_t>(&entry));
    as->Movq(as->rcx, {.base = as->rcx});
  } else {
    as->Movq(as->rcx, reinterpret_cast<uintptr_t>(code));
  }
  as->Jmp(as->rcx);
}
void EmitIndirectDispatch(Asm *as, Asm::Register target) {
  if (target != as->rax)
    as->Movq(as->rax, target);
  auto *outside = as->MakeLabel();
  // Unsigned subtraction rejects addresses below the text segment too.
  as->Movq(as->rcx, -first);
  as->Addq(as->rcx, as->rax);
  as->Movq(as->rdx, limit - first - 4);
  as->Cmpq(as->rcx, as->rdx);
  as->Jcc(Asm::Condition::kAbove, *outside);
  as->Testl(as->rcx, 3);
  as->Jcc(Asm::Condition::kNotZero, *outside);
  // A four-byte instruction indexes an eight-byte code pointer.
  as->Movq(as->rdx, reinterpret_cast<uintptr_t>(entries.get()));
  as->Movq(as->rcx,
           {.base = as->rdx, .index = as->rcx, .scale = Asm::kTimesTwo});
  as->Jmp(as->rcx);
  as->Bind(outside);
  EmitExitGeneratedCode(as, as->rax);
}
void EmitInterpretInsn(Asm *as, GuestAddr pc) {
  as->Movq(as->rax, pc);
  EmitExitGeneratedCode(as, as->rax);
}
void EmitSyscall(Asm *as, GuestAddr pc) { EmitInterpretInsn(as, pc); }

namespace {
// Digitalis probes a whole region twice when loop detection is enabled.
// A64 conditional branches encode at least 14 displacement bits at bit 5,
// and B/BL encode 26 at bit 0. False positives just keep the normal probe.
bool may_loop(GuestAddr start, GuestAddr end) {
  for (auto pc = start; pc < end; pc += 4) {
    uint32_t insn;
    std::memcpy(&insn, reinterpret_cast<const void *>(pc), sizeof(insn));
    const auto delta = (start - pc) >> 2;
    if ((((insn >> 5) ^ delta) & 0x3fff) == 0 ||
        ((insn ^ delta) & 0x3ffffff) == 0)
      return true;
  }
  return false;
}

std::unique_ptr<MachineCode> compile(GuestAddr pc, GuestAddr end) {
  // Chain guest blocks locally. The dispatcher owns callbacks and interpreter
  // exits.
  auto mc = std::make_unique<MachineCode>();
  auto [ok, stop] =
      TryLiteTranslateRegion(pc, mc.get(),
                             {.end_pc = end,
                              .allow_dispatch = true,
                              .allow_in_region_loops = may_loop(pc, end),
                              .counter_threshold_callback = nullptr});
  if (!ok) {
    // Reuse the supported prefix before an interpreter-only instruction.
    if (stop > pc && stop < end)
      return compile(pc, stop);
    return nullptr;
  }
  return mc;
}

// Batch hot PCs under the compiler lock. Each mapping changes from RW to RX
// exactly once. A frequently repeated PC can force a partial batch.
std::array<size_t, 8> pending;
size_t queued = 0;

void flush_batch() {
  struct Block {
    std::unique_ptr<MachineCode> code;
    size_t offset;
  };
  std::array<Block, pending.size()> blocks;
  size_t size = 0;
  const size_t count = std::exchange(queued, 0);
  for (size_t i = 0; i < count; ++i) {
    auto pc = first + pending[i] * 4;
    auto &block = blocks[i];
    block.code = compile(pc, pc + std::min<GuestAddr>(limit - pc, 64 * 4));
    block.offset = size;
    if (block.code)
      size += (size_t(block.code->install_size()) + 15) & ~size_t{15};
  }
  if (!size)
    return;
  auto mem = static_cast<uint8_t *>(mmap(nullptr, size, PROT_READ | PROT_WRITE,
                                         MAP_PRIVATE | MAP_ANONYMOUS, -1, 0));
  if (mem == MAP_FAILED)
    return;
  for (auto &block : blocks) {
    if (!block.code)
      continue;
    RecoveryMap recovery;
    block.code->InstallUnsafe(mem + block.offset, &recovery);
  }
  if (mprotect(mem, size, PROT_READ | PROT_EXEC)) {
    executable_memory = false;
    munmap(mem, size);
    return;
  }
  for (size_t i = 0; i < count; ++i)
    if (blocks[i].code)
      entries[pending[i]].store(mem + blocks[i].offset,
                                std::memory_order_release);
}
} // namespace

extern "C" void guest_text(GuestAddr address, size_t bytes) {
  if (entries || bytes < 4 || (address & 3) || !host_platform::kHasSSE4_2)
    return;
  size_t count = bytes / 4;
  entries.reset(new (std::nothrow) Entry[count]);
  hits.reset(new (std::nothrow) std::atomic<unsigned char>[count]);
  if (!entries || !hits)
    return;
  std::fill_n(entries.get(), count, cold);
  first = address;
  limit = address + (bytes & ~size_t{3});
}

bool run_block(ThreadState *state) {
  auto pc = state->cpu.insn_addr;
  if (pc < first || pc >= limit || (pc & 3))
    return false;
  auto index = (pc - first) / 4;
  auto code = entries[index].load(std::memory_order_acquire);
  if (code == cold) {
    constexpr unsigned threshold = 16;
    auto count = hits[index].load(std::memory_order_relaxed);
    constexpr unsigned force = threshold + 8;
    if (count >= force ||
        !hits[index].compare_exchange_weak(count, count + 1,
                                           std::memory_order_relaxed) ||
        (count + 1 != threshold && count + 1 != force))
      return false;
    ScopedErrno preserve_errno;
    std::lock_guard lock(compiler);
    if (!executable_memory)
      return false;
    if (count + 1 == threshold)
      pending[queued++] = index;
    if (queued == pending.size() ||
        hits[index].load(std::memory_order_relaxed) >= force)
      flush_batch();
    code = entries[index].load(std::memory_order_acquire);
    if (code == cold)
      return false;
  }
  berberis_RunGeneratedCode(state, code);
  // A syscall or interpreter exit can resume at the same address. Take a
  // single interpreter step there so the dispatcher always makes progress.
  return state->cpu.insn_addr != pc;
}
} // namespace berberis
