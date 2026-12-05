//! Iterative removal and preference detection, shared by the cipher suite and group enumerations.
//!
//! Discovery offers a list of code points again and again without the one the server chose, until it
//! accepts none. Preference: the found code points are offered once as found and once reversed — the same
//! choice both times means the server decides by its own order.

use crate::Preference;

/// One hello offering `ids` (cipher suites or groups).
pub(crate) trait Offer {
    /// What is offered, plural (`suites`, `groups`), for messages.
    const WHAT: &'static str;

    /// `Ok(Some(id))` = the server chose `id` (one of `ids`), `Ok(None)` = none acceptable, `Err` = anything
    /// else (incl. a choice that was not offered); stops the enumeration.
    async fn offer(&self, ids: &[u16]) -> Result<Option<u16>, String>;
}

/// The accepted ones among `candidates`, in the order the server chose them; `Err` keeps those found so far.
pub(crate) async fn discover<O: Offer>(
    probe: &O,
    candidates: &[u16],
) -> Result<Vec<u16>, (Vec<u16>, String)> {
    let mut remaining = candidates.to_vec();
    let mut accepted = Vec::new();
    while !remaining.is_empty() {
        match probe.offer(&remaining).await {
            Ok(Some(id)) => {
                remaining.retain(|offered| *offered != id);
                accepted.push(id);
            }
            Ok(None) => break,
            Err(reason) => return Err((accepted, reason)),
        }
    }
    Ok(accepted)
}

/// Whose order decides among `found` (at least two, all accepted before).
pub(crate) async fn preference<O: Offer>(probe: &O, found: &[u16]) -> Result<Preference, String> {
    let reversed: Vec<u16> = found.iter().rev().copied().collect();
    let first = probe.offer(found).await?;
    let second = probe.offer(&reversed).await?;
    let (Some(first), Some(second)) = (first, second) else { return Err(rejected_again::<O>()) };
    Ok(if first == second {
        Preference::Server
    } else if first == found[0] && second == reversed[0] {
        Preference::Client
    } else {
        Preference::Mixed
    })
}

/// The server's preference order of `found` (all accepted): offered again and again without the chosen.
pub(crate) async fn order<O: Offer>(probe: &O, found: &[u16]) -> Result<Vec<u16>, String> {
    let mut remaining = found.to_vec();
    let mut ordered = Vec::with_capacity(found.len());
    while remaining.len() > 1 {
        let Some(id) = probe.offer(&remaining).await? else { return Err(rejected_again::<O>()) };
        remaining.retain(|offered| *offered != id);
        ordered.push(id);
    }
    ordered.extend(remaining);
    Ok(ordered)
}

fn rejected_again<O: Offer>() -> String {
    format!("server rejected the {} it had accepted before", O::WHAT)
}
