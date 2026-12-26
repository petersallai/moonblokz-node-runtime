//! MoonBlokz node runtime: boots the blockchain and drives it on embassy.
//!
//! Hardware-independent (DEC-288): the board binary chooses the crypto and
//! storage backends, the capacity profile, the cores and the stacks, loads the
//! signing key from storage (a backend-inherent call no generic code can name,
//! DEC-267), and wraps [`run`] in its own `#[embassy_executor::task]`. The radio
//! simulator wraps the same function in its own task pool (Story 11.5).

#![no_std]
#![forbid(unsafe_code)]

use core::mem::MaybeUninit;

use embassy_futures::select::{Either, select};
use embassy_sync::blocking_mutex::raw::RawMutex;
use embassy_sync::channel::Receiver;
use embassy_time::{Instant, Timer};
use moonblokz_blockchain::api::RestartRejectReason;
use moonblokz_blockchain::{
    Blockchain, GenesisRejectReason, InitOutcome, LifecyclePhase, NextCall,
    REPLENISHMENT_SNAPSHOT_MAX, StoredBlock, TickOutcome,
};
use moonblokz_chain_types::MAX_BLOCK_SIZE;
use moonblokz_configuration::{ChainConfiguration, NoopConfigChangeSink};
use moonblokz_crypto::{CryptoTrait, PRIVATE_KEY_SIZE, PUBLIC_KEY_SIZE};
use moonblokz_storage::StorageTrait;

/// The node-seed domain, see [`node_seed`].
const NODE_SEED_DOMAIN: &[u8] = b"MoonBlokz/node-seed/v1";

/// A production node's construction seed from its private key and 32 bytes of
/// the board's entropy (DEC-377): `SHA-256("MoonBlokz/node-seed/v1" ‖ key ‖
/// entropy)`. The key keeps the seed secret and per-node even where the
/// hardware source is weak; the entropy makes it fresh at each boot.
///
/// The seed is the board's to supply, through this runtime; the blockchain
/// only takes the 32 bytes and derives every sub-seed from them. Which entropy
/// is good is the hardware's question: the RP2040 board mixes its
/// ring-oscillator bits with the key through this function; a board with a
/// cryptographic TRNG may pass its output through it as well, or directly. The
/// board computes it where it loads the key, before the key goes into its
/// crypto backend (FR68). A simulator or a test passes a known seed to [`run`]
/// instead, which is what replays a run.
pub fn node_seed(private_key: &[u8; PRIVATE_KEY_SIZE], entropy: &[u8; 32]) -> [u8; 32] {
    let mut preimage = [0u8; NODE_SEED_DOMAIN.len() + PRIVATE_KEY_SIZE + 32];
    let (domain, rest) = preimage.split_at_mut(NODE_SEED_DOMAIN.len());
    domain.copy_from_slice(NODE_SEED_DOMAIN);
    rest[..PRIVATE_KEY_SIZE].copy_from_slice(private_key);
    rest[PRIVATE_KEY_SIZE..].copy_from_slice(entropy);
    moonblokz_chain_types::calculate_hash(&preimage)
}

/// A command from the node's local interface (architecture §1.4 `local_api`).
pub enum LocalCommand {
    /// Found the chain on node #0 (FR54, DEC-292). Honored only when this node
    /// is node #0 and booted on empty storage.
    Genesis {
        /// `initial_total_network_currency`.
        currency: u64,
    },
}

/// Boots the blockchain and serves it forever.
///
/// Constructs the `Blockchain` in place, restores it with
/// `initialize_from_storage`, then waits on whichever comes first: the
/// blockchain's `NextCall` deadline (`on_tick`) or a local command. After every
/// blockchain call (the boot outcome logged first) it calls `after_call` with
/// whether the node is Ready: the board's watchdog settles its boot-loop
/// counter on the first call and bounds a stalled call by the phase (DEC-322,
/// DEC-431, DEC-432).
///
/// **Placement (DEC-290).** The `Blockchain` is a local of this function and
/// stays alive across its suspend points, so it is a field of this future, and
/// through the caller's `#[embassy_executor::task]` it lives in that task's
/// static `TaskStorage`, not on a stack. `crypto` and `storage` are taken by
/// value; the board lends its storage as `&mut`, so the backend itself stays in
/// the board's task once (DEC-297), and measures what the copies cost (Story
/// 12.1 AC7).
#[allow(clippy::too_many_arguments)]
pub async fn run<
    C: CryptoTrait,
    S: StorageTrait,
    M: RawMutex,
    const Q: usize,
    const MAX_NODES: usize,
    const SNAKE_CHAIN_LENGTH_MAX: u32,
    const MAX_BLOCKS: usize,
    const MAX_BRANCH_COUNT: usize,
    const AVAILABLE_UTXO_BYTES: usize,
    const MEMPOOL_COMPACT_BYTES: usize,
    const MEMPOOL_MAX_ENTRIES: usize,
>(
    crypto: C,
    storage: S,
    local_node_id: u32,
    node_zero_public_key: [u8; PUBLIC_KEY_SIZE],
    seed: [u8; 32],
    genesis_chain_config: &'static [u8],
    commands: Receiver<'_, M, LocalCommand, Q>,
    after_call: fn(bool),
) -> ! {
    type Chain<
        C,
        S,
        const N: usize,
        const W: u32,
        const B: usize,
        const R: usize,
        const U: usize,
        const MB: usize,
        const ME: usize,
    > = Blockchain<C, S, ChainConfiguration<NoopConfigChangeSink>, N, W, B, R, U, MB, ME>;

    let mut slot: MaybeUninit<
        Chain<
            C,
            S,
            MAX_NODES,
            SNAKE_CHAIN_LENGTH_MAX,
            MAX_BLOCKS,
            MAX_BRANCH_COUNT,
            AVAILABLE_UTXO_BYTES,
            MEMPOOL_COMPACT_BYTES,
            MEMPOOL_MAX_ENTRIES,
        >,
    > = MaybeUninit::uninit();
    let chain_config = ChainConfiguration::new(
        NoopConfigChangeSink,
        Chain::<
            C,
            S,
            MAX_NODES,
            SNAKE_CHAIN_LENGTH_MAX,
            MAX_BLOCKS,
            MAX_BRANCH_COUNT,
            AVAILABLE_UTXO_BYTES,
            MEMPOOL_COMPACT_BYTES,
            MEMPOOL_MAX_ENTRIES,
        >::BUILD_LIMITS,
    );
    let bc = Blockchain::init(
        &mut slot,
        crypto,
        storage,
        chain_config,
        local_node_id,
        node_zero_public_key,
        seed,
    );

    // LOAD-BEARING AWAIT — do not "clean up" this line. Keeping `slot` alive
    // across a suspend point is what makes it a field of this future, i.e. of
    // the caller's static `TaskStorage`, instead of a ~100 KB transient on the
    // poll stack. No compiler warning catches its removal (DEC-290; the
    // in-place initialization design, MoonBlokz part X/2).
    embassy_futures::yield_now().await;

    let (started_collecting, mut next) = restore(bc);
    after_call(bc.current_phase() == LifecyclePhase::Ready);
    // `StartedCollecting` is the only proof that durable storage is empty;
    // `process_genesis` itself checks only in-memory state (DEC-292).
    let may_found_chain = local_node_id == 0 && started_collecting;

    loop {
        match select(wait_until(&next), commands.receive()).await {
            Either::First(()) => next = tick(bc),
            Either::Second(LocalCommand::Genesis { currency }) => {
                if !may_found_chain {
                    log::warn!("genesis refused: not node #0 booted on empty storage");
                    continue;
                }
                // Genesis returns no `NextCall`; ask for the first one once
                // `found_chain`'s frame (the genesis blocks) is popped.
                if found_chain(bc, currency, genesis_chain_config) {
                    next = tick(bc);
                }
            }
        }
        after_call(bc.current_phase() == LifecyclePhase::Ready);
    }
}

// The blockchain calls run out of line (`restore`, `tick`, `found_chain`): what
// they keep on the stack is then popped when they return, instead of widening
// `run`'s poll frame, which stays under every later call (Story 12.1 AC7).

/// `initialize_from_storage`, logged; `true` when the node started collecting
/// on empty storage.
#[inline(never)]
fn restore<
    C: CryptoTrait,
    S: StorageTrait,
    const MAX_NODES: usize,
    const SNAKE_CHAIN_LENGTH_MAX: u32,
    const MAX_BLOCKS: usize,
    const MAX_BRANCH_COUNT: usize,
    const AVAILABLE_UTXO_BYTES: usize,
    const MEMPOOL_COMPACT_BYTES: usize,
    const MEMPOOL_MAX_ENTRIES: usize,
>(
    bc: &mut Blockchain<
        C,
        S,
        ChainConfiguration<NoopConfigChangeSink>,
        MAX_NODES,
        SNAKE_CHAIN_LENGTH_MAX,
        MAX_BLOCKS,
        MAX_BRANCH_COUNT,
        AVAILABLE_UTXO_BYTES,
        MEMPOOL_COMPACT_BYTES,
        MEMPOOL_MAX_ENTRIES,
    >,
) -> (bool, NextCall) {
    let (outcome, next) = bc.initialize_from_storage(now_ms());
    log_boot(&outcome);
    (matches!(outcome, InitOutcome::StartedCollecting), next)
}

/// Logs the boot outcome. Out of line, so its formatting temporaries do not
/// widen `restore`'s frame, which stays under the whole FR3 pass.
#[inline(never)]
fn log_boot(outcome: &InitOutcome) {
    let InitOutcome::Rejected(reason) = outcome else {
        log::info!("boot: {}", init_outcome_name(outcome));
        return;
    };
    // The node cannot serve a chain. Usually the firmware does not match the
    // stored chain (anchor, signature scheme, block-size tier, or a `MAX_NODES`
    // below the chain's node cap), and flashing the matching build recovers it
    // without erasing anything (Story 12.1 DN1).
    let hint = match reason {
        RestartRejectReason::ControlPlaneUnreadable => {
            "the storage failed while reading; check the flash, or erase the flash and re-provision"
        }
        RestartRejectReason::ChainConfigUnusable | RestartRejectReason::NoUsableTree => {
            "the stored chain does not match this firmware: flash the matching build (erasing the flash loses the chain)"
        }
        RestartRejectReason::AlreadyInitialized => {
            "internal: the blockchain was already initialized"
        }
    };
    log::error!("boot: {}; {}", init_outcome_name(outcome), hint);
}

/// `on_tick` at the deadline; returns the next one.
#[inline(never)]
fn tick<
    C: CryptoTrait,
    S: StorageTrait,
    const MAX_NODES: usize,
    const SNAKE_CHAIN_LENGTH_MAX: u32,
    const MAX_BLOCKS: usize,
    const MAX_BRANCH_COUNT: usize,
    const AVAILABLE_UTXO_BYTES: usize,
    const MEMPOOL_COMPACT_BYTES: usize,
    const MEMPOOL_MAX_ENTRIES: usize,
>(
    bc: &mut Blockchain<
        C,
        S,
        ChainConfiguration<NoopConfigChangeSink>,
        MAX_NODES,
        SNAKE_CHAIN_LENGTH_MAX,
        MAX_BLOCKS,
        MAX_BRANCH_COUNT,
        AVAILABLE_UTXO_BYTES,
        MEMPOOL_COMPACT_BYTES,
        MEMPOOL_MAX_ENTRIES,
    >,
) -> NextCall {
    let (outcome, next) = bc.on_tick(now_ms());
    // Exhaustive, so an added outcome is a compile error here.
    match outcome {
        TickOutcome::Idle => {}
        // The radio mapping (FR66) is a later Epic 12 story.
        TickOutcome::SendParentRecoveryRequest(_) => {
            log::debug!("tick: parent-recovery request (radio not wired; dropped)")
        }
        TickOutcome::SendCreatedBlock(created) => relay_stored(bc, &created, "created"),
        // FR47 / DEC-491: a grace expiry's support; the radio mapping (FR66)
        // is a later Epic 12 story.
        TickOutcome::SendSupport(_) => {
            log::debug!("tick: support (radio not wired; dropped)")
        }
        // DEC-457: a block FR9 pacing held, released by this tick; the radio
        // relays it with an unknown sender (FR66, Epic 12).
        TickOutcome::RelayReleasedBlock(released) => relay_stored(bc, &released, "released"),
        TickOutcome::SendMempoolReplenishmentRequest => request_replenishment(bc),
    }
    next
}

/// Reads the block `on_tick` created or released (DEC-447, DEC-457) for the
/// radio; `kind` names which. Out of line on purpose: the block buffer then
/// lives in this frame, after `on_tick` has returned, never under the
/// creation path's depth (Story 8.3).
#[inline(never)]
fn relay_stored<
    C: CryptoTrait,
    S: StorageTrait,
    const MAX_NODES: usize,
    const SNAKE_CHAIN_LENGTH_MAX: u32,
    const MAX_BLOCKS: usize,
    const MAX_BRANCH_COUNT: usize,
    const AVAILABLE_UTXO_BYTES: usize,
    const MEMPOOL_COMPACT_BYTES: usize,
    const MEMPOOL_MAX_ENTRIES: usize,
>(
    bc: &Blockchain<
        C,
        S,
        ChainConfiguration<NoopConfigChangeSink>,
        MAX_NODES,
        SNAKE_CHAIN_LENGTH_MAX,
        MAX_BLOCKS,
        MAX_BRANCH_COUNT,
        AVAILABLE_UTXO_BYTES,
        MEMPOOL_COMPACT_BYTES,
        MEMPOOL_MAX_ENTRIES,
    >,
    stored: &StoredBlock,
    kind: &str,
) {
    let mut buf = [0u8; MAX_BLOCK_SIZE];
    // The radio mapping (FR66) is a later Epic 12 story.
    match bc.stored_block(stored, &mut buf) {
        Some(block) => log::info!(
            "tick: {} block {} (radio not wired; dropped)",
            kind,
            block.sequence()
        ),
        None => log::warn!("tick: {} block no longer held; dropped", kind),
    }
}

/// Fills the FR46 replenishment request (DEC-461): the `hash_crc32` values of
/// the transactions the next block could include, in FR45 order, at most one
/// block's worth (`REPLENISHMENT_SNAPSHOT_MAX` × 4 B, under 100 B; one radio
/// packet in the KB's 4 B item format). Out of line, like [`relay_stored`]:
/// the array lives only in this frame, after `on_tick` has returned.
#[inline(never)]
fn request_replenishment<
    C: CryptoTrait,
    S: StorageTrait,
    const MAX_NODES: usize,
    const SNAKE_CHAIN_LENGTH_MAX: u32,
    const MAX_BLOCKS: usize,
    const MAX_BRANCH_COUNT: usize,
    const AVAILABLE_UTXO_BYTES: usize,
    const MEMPOOL_COMPACT_BYTES: usize,
    const MEMPOOL_MAX_ENTRIES: usize,
>(
    bc: &Blockchain<
        C,
        S,
        ChainConfiguration<NoopConfigChangeSink>,
        MAX_NODES,
        SNAKE_CHAIN_LENGTH_MAX,
        MAX_BLOCKS,
        MAX_BRANCH_COUNT,
        AVAILABLE_UTXO_BYTES,
        MEMPOOL_COMPACT_BYTES,
        MEMPOOL_MAX_ENTRIES,
    >,
) {
    let mut snapshot = [0u32; REPLENISHMENT_SNAPSHOT_MAX];
    let count = bc.replenishment_snapshot(&mut snapshot);
    // The radio mapping (FR66) is a later Epic 12 story.
    log::debug!(
        "tick: replenishment request, {} items (radio not wired; dropped)",
        count
    );
}

/// Runs node #0's genesis; `true` when it succeeded (the caller then ticks
/// for the first `NextCall`).
///
/// Out of line on purpose: the two genesis blocks (about 2 KB each) then live in
/// this frame, which is popped before the next call into the blockchain,
/// instead of in `run`'s poll frame, which stays under every later call
/// (Story 12.1 AC7). So it does not tick itself: the tick would run under
/// the genesis blocks (Story 8.3: `on_tick` creates blocks, and its depth
/// set the node's peak there).
#[inline(never)]
fn found_chain<
    C: CryptoTrait,
    S: StorageTrait,
    const MAX_NODES: usize,
    const SNAKE_CHAIN_LENGTH_MAX: u32,
    const MAX_BLOCKS: usize,
    const MAX_BRANCH_COUNT: usize,
    const AVAILABLE_UTXO_BYTES: usize,
    const MEMPOOL_COMPACT_BYTES: usize,
    const MEMPOOL_MAX_ENTRIES: usize,
>(
    bc: &mut Blockchain<
        C,
        S,
        ChainConfiguration<NoopConfigChangeSink>,
        MAX_NODES,
        SNAKE_CHAIN_LENGTH_MAX,
        MAX_BLOCKS,
        MAX_BRANCH_COUNT,
        AVAILABLE_UTXO_BYTES,
        MEMPOOL_COMPACT_BYTES,
        MEMPOOL_MAX_ENTRIES,
    >,
    currency: u64,
    genesis_chain_config: &[u8],
) -> bool {
    match bc.process_genesis(currency, genesis_chain_config) {
        Ok(blocks) => {
            log::info!(
                "genesis: block #0 {}, block #1 {}",
                Hex(blocks.block_zero.hash()),
                Hex(blocks.block_one.hash())
            );
            true
        }
        Err(reason) => {
            log::warn!("genesis refused: {}", genesis_reject_name(&reason));
            false
        }
    }
}

/// A whole hash in plain hexadecimal, as in the FR64 records (DEC-635).
struct Hex([u8; 32]);

impl core::fmt::Display for Hex {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        self.0.iter().try_for_each(|byte| write!(f, "{byte:02x}"))
    }
}

/// Local monotonic milliseconds since boot (architecture §1.5).
fn now_ms() -> u64 {
    Instant::now().as_millis()
}

/// Resolves at the `NextCall` deadline; never resolves on `Idle`.
async fn wait_until(next: &NextCall) {
    match next {
        NextCall::At(at) => Timer::at(Instant::from_millis(*at)).await,
        NextCall::Idle => core::future::pending().await,
    }
}

// The outcome enums carry no `Debug` in production (§0), so they are named by
// hand; an added variant is a compile error here.
fn init_outcome_name(outcome: &InitOutcome) -> &'static str {
    match outcome {
        InitOutcome::StartedCollecting => "StartedCollecting",
        InitOutcome::ResumedReady => "ResumedReady",
        InitOutcome::ResumedCollecting => "ResumedCollecting",
        InitOutcome::Rejected(RestartRejectReason::ControlPlaneUnreadable) => {
            "Rejected(ControlPlaneUnreadable)"
        }
        InitOutcome::Rejected(RestartRejectReason::ChainConfigUnusable) => {
            "Rejected(ChainConfigUnusable)"
        }
        InitOutcome::Rejected(RestartRejectReason::NoUsableTree) => "Rejected(NoUsableTree)",
        InitOutcome::Rejected(RestartRejectReason::AlreadyInitialized) => {
            "Rejected(AlreadyInitialized)"
        }
    }
}

fn genesis_reject_name(reason: &GenesisRejectReason) -> &'static str {
    match reason {
        GenesisRejectReason::LocalNodeIdNotZero => "LocalNodeIdNotZero",
        GenesisRejectReason::StorageNotEmpty => "StorageNotEmpty",
        GenesisRejectReason::InitialChainConfigTooLarge => "InitialChainConfigTooLarge",
        GenesisRejectReason::InitialChainConfigRejected => "InitialChainConfigRejected",
        GenesisRejectReason::StorageSaveFailed => "StorageSaveFailed",
        GenesisRejectReason::StorageNotInitialized => "StorageNotInitialized",
        GenesisRejectReason::GenesisBlockExceedsBlockSizeLimit => {
            "GenesisBlockExceedsBlockSizeLimit"
        }
        GenesisRejectReason::KeyMismatch => "KeyMismatch",
    }
}

#[cfg(test)]
mod tests;
