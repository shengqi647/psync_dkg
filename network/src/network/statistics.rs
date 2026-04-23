use core::default::Default;
use core::option::Option;
use core::option::Option::None;
use std::collections::BTreeMap;
use std::time::Instant;

use crate::message::Id;
use serde::{Deserialize, Serialize};

#[derive(Debug)]
pub(super) struct ManagerStats {
    start: Instant,
    sent_bytes: usize,
    sent_count: usize,
    peer_count: usize,
    handle_stats: Vec<HandleStats>,

    sent_bytes_map: BTreeMap<usize, usize>,
    sent_count_map: BTreeMap<usize, usize>,
    sent_bytes_type_map: BTreeMap<String, usize>,
    sent_count_type_map: BTreeMap<String, usize>,
}

impl ManagerStats {
    #[inline]
    pub fn new(peer_count: usize) -> Self {
        Self {
            peer_count,
            sent_count: 0,
            sent_bytes: 0,
            handle_stats: Vec::new(),
            start: Instant::now(),
            sent_bytes_map: BTreeMap::new(),
            sent_count_map: BTreeMap::new(),
            sent_bytes_type_map: BTreeMap::new(),
            sent_count_type_map: BTreeMap::new(),
        }
    }

    #[inline]
    pub fn add_handle_stats(&mut self, handle_stats: HandleStats) {
        self.handle_stats.push(handle_stats);
    }

    #[inline]
    pub fn send(&mut self, id: Id, msg_type: &'static str, len_bytes: usize) {
        self.sent_bytes += len_bytes;
        self.sent_count += 1;

        let x = id.instance0();
        let k = x / 1000;

        *self.sent_bytes_map.entry(k).or_insert(0) += len_bytes;
        *self.sent_count_map.entry(k).or_insert(0) += 1;

        *self
            .sent_bytes_type_map
            .entry(msg_type.to_string())
            .or_insert(0) += len_bytes;
        *self
            .sent_count_type_map
            .entry(msg_type.to_string())
            .or_insert(0) += 1;
    }
    #[inline]
    pub fn broadcast(&mut self, id: Id, msg_type: &'static str, len_bytes: usize) {
        self.sent_bytes += len_bytes * self.peer_count;
        self.sent_count += self.peer_count;

        let x = id.instance0();
        let k = x / 1000;

        *self.sent_bytes_map.entry(k).or_insert(0) += len_bytes * self.peer_count;
        *self.sent_count_map.entry(k).or_insert(0) += self.peer_count;

        *self
            .sent_bytes_type_map
            .entry(msg_type.to_string())
            .or_insert(0) += len_bytes * self.peer_count;
        *self
            .sent_count_type_map
            .entry(msg_type.to_string())
            .or_insert(0) += self.peer_count;
    }

    #[inline]
    pub fn finalize(self) -> FinalizedManagerStats {
        FinalizedManagerStats::new(self)
    }
}

#[derive(Debug)]
pub(super) struct HandleStats {
    label: Option<String>,
    start: Option<Instant>,
    end: Option<Instant>,
    events: Vec<(String, Instant)>,
}

impl Default for HandleStats {
    #[inline]
    fn default() -> Self {
        Self {
            label: None,
            start: None,
            end: None,
            events: Vec::new(),
        }
    }
}

impl HandleStats {
    pub fn set_label<L: Into<String>>(&mut self, label: L) {
        if self.label.is_none() {
            self.label = Some(label.into());
        }
    }

    #[inline]
    pub fn start(&mut self) {
        if self.start.is_none() {
            self.start = Some(Instant::now());
        }
    }

    #[inline]
    pub fn end(&mut self) {
        if self.start.is_some() {
            self.end = Some(Instant::now());
        }
    }

    pub fn event<L: Into<String>>(&mut self, label: L) {
        if self.start.is_some() {
            self.events.push((label.into(), Instant::now()))
        }
    }
}

#[derive(Debug, Serialize, Deserialize)]
pub struct FinalizedManagerStats {
    sent_bytes: usize,
    sent_count: usize,
    handle_stats: Vec<FinalizedHandleStats>,

    sent_bytes_map: BTreeMap<usize, usize>,
    sent_count_map: BTreeMap<usize, usize>,

    sent_bytes_type_map: BTreeMap<String, usize>,
    sent_count_type_map: BTreeMap<String, usize>,
}

impl FinalizedManagerStats {
    fn new(manager_stats: ManagerStats) -> Self {
        Self {
            sent_bytes: manager_stats.sent_bytes,
            sent_count: manager_stats.sent_count,
            sent_bytes_map: manager_stats.sent_bytes_map,
            sent_count_map: manager_stats.sent_count_map,
            sent_bytes_type_map: manager_stats.sent_bytes_type_map,
            sent_count_type_map: manager_stats.sent_count_type_map,
            handle_stats: manager_stats
                .handle_stats
                .into_iter()
                .map(|s| FinalizedHandleStats::new(s, manager_stats.start))
                .collect(),
        }
    }

    #[inline]
    pub fn sent_bytes(&self) -> usize {
        self.sent_bytes
    }

    #[inline]
    pub fn sent_count(&self) -> usize {
        self.sent_count
    }

    #[inline]
    pub fn sent_bytes_map(&self) -> &BTreeMap<usize, usize> {
        &self.sent_bytes_map
    }

    #[inline]
    pub fn sent_count_map(&self) -> &BTreeMap<usize, usize> {
        &self.sent_count_map
    }

    #[inline]
    pub fn sent_bytes_type_map(&self) -> &BTreeMap<String, usize> {
        &self.sent_bytes_type_map
    }

    #[inline]
    pub fn sent_count_type_map(&self) -> &BTreeMap<String, usize> {
        &self.sent_count_type_map
    }

    pub fn dump_bucket_maps(&self) {
        println!("sent_bytes_map (bucket -> bytes):");
        for (k, v) in &self.sent_bytes_map {
            println!("  {} => {}", k, v);
        }

        println!("sent_count_map (bucket -> count):");
        for (k, v) in &self.sent_count_map {
            println!("  {} => {}", k, v);
        }

        println!("sent_bytes_type_map (msg_type -> bytes):");
        for (k, v) in &self.sent_bytes_type_map {
            println!("  {} => {}", k, v);
        }

        println!("sent_count_type_map (msg_type -> count):");
        for (k, v) in &self.sent_count_type_map {
            println!("  {} => {}", k, v);
        }
    }

    #[inline]
    pub fn handle_stats(&self) -> &Vec<FinalizedHandleStats> {
        &self.handle_stats
    }
}

#[derive(Debug, Serialize, Deserialize)]
pub struct FinalizedHandleStats {
    label: Option<String>,
    start: Option<u128>,
    end: Option<u128>,
    events: Vec<(String, u128)>,

    stages: Vec<(String, u128)>,
}

impl FinalizedHandleStats {
    fn new(handle_stats: HandleStats, earlier: Instant) -> Self {
        let start = handle_stats
            .start
            .and_then(|i| Some(i.duration_since(earlier).as_millis()));
        let end = handle_stats
            .end
            .and_then(|i| Some(i.duration_since(earlier).as_millis()));
        let events: Vec<(String, u128)> = handle_stats
            .events
            .into_iter()
            .map(|(l, i)| (l, i.duration_since(earlier).as_millis()))
            .collect();

        let mut stages: Vec<(String, u128)> = Vec::new();

        if let (Some(s), Some(e)) = (start, end) {
            if events.is_empty() {
                stages.push(("start -> end".to_string(), e.saturating_sub(s)));
            } else {
                let (first_label, first_t) = &events[0];
                stages.push((
                    format!("start -> {}", first_label),
                    first_t.saturating_sub(s),
                ));

                for i in 0..events.len().saturating_sub(1) {
                    let (l1, t1) = &events[i];
                    let (l2, t2) = &events[i + 1];
                    stages.push((format!("{} -> {}", l1, l2), t2.saturating_sub(*t1)));
                }

                let (last_label, last_t) = events.last().unwrap();
                stages.push((format!("{} -> end", last_label), e.saturating_sub(*last_t)));
            }
        }

        Self {
            label: handle_stats.label,
            start,
            end,
            events,
            stages,
        }
    }

    #[inline]
    pub fn get_label(&self) -> &Option<String> {
        &self.label
    }

    #[inline]
    pub fn get_start(&self) -> Option<u128> {
        self.start
    }

    #[inline]
    pub fn get_end(&self) -> Option<u128> {
        self.end
    }

    #[inline]
    pub fn get_events(&self) -> &Vec<(String, u128)> {
        &self.events
    }

    #[inline]
    pub fn get_stages(&self) -> &Vec<(String, u128)> {
        &self.stages
    }
    pub fn dump_stages(&self) {
        let name = self.label.as_deref().unwrap_or("<no label>");
        println!("HandleStats stages: {}", name);

        if self.start.is_none() || self.end.is_none() {
            println!("  (no start/end, cannot compute stages)");
            return;
        }

        if self.stages.is_empty() {
            println!("  (no stages)");
            return;
        }

        for (stage, ms) in &self.stages {
            println!("  {}: {} ms", stage, ms);
        }

        if let (Some(s), Some(e)) = (self.start, self.end) {
            println!("  TOTAL: {} ms", e.saturating_sub(s));
        }
    }

    #[inline]
    pub fn duration(&self) -> Option<u128> {
        self.end.and_then(|e| Some(e - self.start.unwrap()))
    }
}
