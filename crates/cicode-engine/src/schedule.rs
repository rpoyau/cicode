use std::collections::BTreeMap;

use cicode_core::json::JsonValue;
use cicode_core::sha256::sha256_hex;

use crate::value::RuntimeValue;

/// Deterministic exact-integer Calendar Timeline + Spatial Map domain evaluator.
/// Zero IEEE-754 floats: travel distance uses exact Manhattan ticks `|dx| + |dy|` and quadrance `dx^2 + dy^2`.
pub fn eval_schedule_verb(
    verb: &str,
    direct_object: Option<&RuntimeValue>,
    preps: &BTreeMap<String, RuntimeValue>,
) -> Option<RuntimeValue> {
    match verb {
        "project_timeline" => Some(exec_project_timeline(preps)),
        "project_map" => Some(exec_project_map(preps)),
        "expand_recurrence" => Some(exec_expand_recurrence(preps)),
        "check_conflicts" => Some(exec_check_conflicts(preps)),
        "check_travel" => Some(exec_check_travel(preps)),
        "schedule" => Some(exec_schedule(direct_object, preps)),
        _ => None,
    }
}

fn extract_events(val: Option<&RuntimeValue>) -> Vec<BTreeMap<String, RuntimeValue>> {
    match val {
        Some(RuntimeValue::List(xs)) => xs
            .iter()
            .filter_map(|v| match v {
                RuntimeValue::Record(m) => Some(m.clone()),
                _ => None,
            })
            .collect(),
        Some(RuntimeValue::Record(m)) => {
            if let Some(RuntimeValue::List(xs)) = m.get("events") {
                return xs
                    .iter()
                    .filter_map(|v| match v {
                        RuntimeValue::Record(r) => Some(r.clone()),
                        _ => None,
                    })
                    .collect();
            }
            if let Some(RuntimeValue::List(xs)) = m.get("future_events") {
                return xs
                    .iter()
                    .filter_map(|v| match v {
                        RuntimeValue::Record(r) => Some(r.clone()),
                        _ => None,
                    })
                    .collect();
            }
            Vec::new()
        }
        _ => Vec::new(),
    }
}

fn extract_window(val: Option<&RuntimeValue>) -> (i128, i128) {
    match val {
        Some(RuntimeValue::Window(u, v)) => (*u, *v),
        _ => (0, 1_000_000),
    }
}

fn ev_int(ev: &BTreeMap<String, RuntimeValue>, key: &str) -> i128 {
    ev.get(key).and_then(RuntimeValue::as_int).unwrap_or(0)
}

fn ev_str<'a>(ev: &'a BTreeMap<String, RuntimeValue>, key: &str) -> &'a str {
    match ev.get(key) {
        Some(RuntimeValue::Str(s)) => s.as_str(),
        _ => "",
    }
}

fn ev_participants(ev: &BTreeMap<String, RuntimeValue>) -> Vec<(String, String)> {
    let mut out = Vec::new();
    if let Some(RuntimeValue::List(ps)) = ev.get("participants") {
        for p in ps {
            if let RuntimeValue::Record(pm) = p {
                let a = ev_str(pm, "actor").to_string();
                let r = ev_str(pm, "role").to_string();
                if !a.is_empty() {
                    out.push((a, r));
                }
            }
        }
    }
    out
}

fn hash_events(events: &[BTreeMap<String, RuntimeValue>]) -> String {
    let arr = JsonValue::Array(
        events
            .iter()
            .map(|m| RuntimeValue::Record(m.clone()).to_json())
            .collect(),
    );
    sha256_hex(arr.to_canonical_string().as_bytes())
}

fn exec_project_timeline(preps: &BTreeMap<String, RuntimeValue>) -> RuntimeValue {
    let past = extract_events(preps.get("from"));
    let future = extract_events(preps.get("with"));
    let (w_start, w_end) = extract_window(preps.get("over"));

    let past_digest = hash_events(&past);
    let mut combined: Vec<BTreeMap<String, RuntimeValue>> = Vec::new();
    let mut past_count = 0i128;
    let mut future_count = 0i128;

    for mut ev in past {
        let s = ev_int(&ev, "start_tick");
        let e = ev_int(&ev, "end_tick");
        if e > w_start && s <= w_end {
            ev.insert(
                "temporal_status".into(),
                RuntimeValue::Str("committed_past".into()),
            );
            combined.push(ev);
            past_count += 1;
        }
    }
    for mut ev in future {
        let s = ev_int(&ev, "start_tick");
        let e = ev_int(&ev, "end_tick");
        if e > w_start && s <= w_end {
            ev.insert(
                "temporal_status".into(),
                RuntimeValue::Str("planned_future".into()),
            );
            combined.push(ev);
            future_count += 1;
        }
    }

    combined.sort_by(|a, b| {
        (
            ev_int(a, "start_tick"),
            ev_int(a, "end_tick"),
            ev_str(a, "id"),
        )
            .cmp(&(
                ev_int(b, "start_tick"),
                ev_int(b, "end_tick"),
                ev_str(b, "id"),
            ))
    });

    let mut rec = BTreeMap::new();
    rec.insert("horizon".into(), RuntimeValue::Window(w_start, w_end));
    rec.insert("past_count".into(), RuntimeValue::Int(past_count));
    rec.insert("future_count".into(), RuntimeValue::Int(future_count));
    rec.insert(
        "total_events".into(),
        RuntimeValue::Int(past_count + future_count),
    );
    rec.insert("past_digest".into(), RuntimeValue::Str(past_digest));
    rec.insert(
        "events".into(),
        RuntimeValue::List(combined.into_iter().map(RuntimeValue::Record).collect()),
    );
    RuntimeValue::Record(rec)
}

fn exec_project_map(preps: &BTreeMap<String, RuntimeValue>) -> RuntimeValue {
    let future = extract_events(preps.get("from"));
    let past = extract_events(preps.get("with"));
    let (w_start, w_end) = extract_window(preps.get("over"));
    let places_map = match preps.get("on") {
        Some(RuntimeValue::Record(m)) => m.clone(),
        _ => BTreeMap::new(),
    };

    let mut all_events: Vec<(bool, BTreeMap<String, RuntimeValue>)> = Vec::new();
    for ev in past {
        let s = ev_int(&ev, "start_tick");
        let e = ev_int(&ev, "end_tick");
        if e > w_start && s <= w_end {
            all_events.push((true, ev));
        }
    }
    for ev in future {
        let s = ev_int(&ev, "start_tick");
        let e = ev_int(&ev, "end_tick");
        if e > w_start && s <= w_end {
            all_events.push((false, ev));
        }
    }
    all_events.sort_by(|(_, a), (_, b)| {
        (
            ev_int(a, "start_tick"),
            ev_int(a, "end_tick"),
            ev_str(a, "id"),
        )
            .cmp(&(
                ev_int(b, "start_tick"),
                ev_int(b, "end_tick"),
                ev_str(b, "id"),
            ))
    });

    // Count occupancy per place and build per-actor chronological spatial route legs.
    let mut place_counts: BTreeMap<String, (i128, i128)> = BTreeMap::new();
    let mut actor_stops: BTreeMap<String, Vec<(String, i128, i128, String)>> = BTreeMap::new();

    for (is_past, ev) in &all_events {
        let place = ev_str(ev, "place").to_string();
        let entry = place_counts.entry(place.clone()).or_insert((0, 0));
        if *is_past {
            entry.0 += 1;
        } else {
            entry.1 += 1;
        }
        let s = ev_int(ev, "start_tick");
        let e = ev_int(ev, "end_tick");
        let id = ev_str(ev, "id").to_string();
        for (actor, _) in ev_participants(ev) {
            actor_stops
                .entry(actor)
                .or_default()
                .push((place.clone(), s, e, id.clone()));
        }
    }

    let mut markers = Vec::new();
    for (pid, pval) in &places_map {
        let (x, y, label, zone) = extract_place_info(pval);
        let (p_cnt, f_cnt) = place_counts.get(pid).copied().unwrap_or((0, 0));
        let mut m = BTreeMap::new();
        m.insert("place_id".into(), RuntimeValue::Str(pid.clone()));
        m.insert("label".into(), RuntimeValue::Str(label));
        m.insert("zone".into(), RuntimeValue::Str(zone));
        m.insert("x".into(), RuntimeValue::Int(x));
        m.insert("y".into(), RuntimeValue::Int(y));
        m.insert("past_events".into(), RuntimeValue::Int(p_cnt));
        m.insert("future_events".into(), RuntimeValue::Int(f_cnt));
        markers.push(RuntimeValue::Record(m));
    }

    let mut routes = Vec::new();
    for (actor, stops) in actor_stops {
        for pair in stops.windows(2) {
            let (p1, _, e1, id1) = &pair[0];
            let (p2, s2, _, id2) = &pair[1];
            let (x1, y1, _, _) = places_map.get(p1).map(extract_place_info).unwrap_or((
                0,
                0,
                String::new(),
                String::new(),
            ));
            let (x2, y2, _, _) = places_map.get(p2).map(extract_place_info).unwrap_or((
                0,
                0,
                String::new(),
                String::new(),
            ));
            let dx = x2 - x1;
            let dy = y2 - y1;
            let manhattan = dx.abs() + dy.abs();
            let quadrance = dx * dx + dy * dy;
            let mut leg = BTreeMap::new();
            leg.insert("actor".into(), RuntimeValue::Str(actor.clone()));
            leg.insert("from_event".into(), RuntimeValue::Str(id1.clone()));
            leg.insert("to_event".into(), RuntimeValue::Str(id2.clone()));
            leg.insert("from_place".into(), RuntimeValue::Str(p1.clone()));
            leg.insert("to_place".into(), RuntimeValue::Str(p2.clone()));
            leg.insert("manhattan_ticks".into(), RuntimeValue::Int(manhattan));
            leg.insert("quadrance".into(), RuntimeValue::Int(quadrance));
            leg.insert("available_gap_ticks".into(), RuntimeValue::Int(s2 - e1));
            leg.insert("feasible".into(), RuntimeValue::Bool(manhattan <= s2 - e1));
            routes.push(RuntimeValue::Record(leg));
        }
    }

    let mut rec = BTreeMap::new();
    rec.insert(
        "place_count".into(),
        RuntimeValue::Int(markers.len() as i128),
    );
    rec.insert(
        "route_leg_count".into(),
        RuntimeValue::Int(routes.len() as i128),
    );
    rec.insert("markers".into(), RuntimeValue::List(markers));
    rec.insert("routes".into(), RuntimeValue::List(routes));
    RuntimeValue::Record(rec)
}

fn extract_place_info(val: &RuntimeValue) -> (i128, i128, String, String) {
    if let RuntimeValue::Record(m) = val {
        let x = ev_int(m, "x");
        let y = ev_int(m, "y");
        let label = ev_str(m, "label").to_string();
        let zone = ev_str(m, "zone").to_string();
        (x, y, label, zone)
    } else {
        (0, 0, String::new(), String::new())
    }
}

fn exec_expand_recurrence(preps: &BTreeMap<String, RuntimeValue>) -> RuntimeValue {
    let (w_start, w_end) = extract_window(preps.get("over"));
    let max_occ = preps
        .get("with")
        .and_then(RuntimeValue::as_int)
        .unwrap_or(12)
        .clamp(1, 256);

    let mut expanded = Vec::new();
    if let Some(RuntimeValue::Record(patch)) = preps.get("from") {
        let base_id = ev_str(patch, "id").to_string();
        let start = ev_int(patch, "start_tick");
        let end = ev_int(patch, "end_tick");
        let (interval, raw_count) = match patch.get("recurrence") {
            Some(RuntimeValue::Record(rm)) => (
                ev_int(rm, "interval_ticks").max(0),
                ev_int(rm, "count").clamp(1, max_occ),
            ),
            _ => (0, 1),
        };
        for k in 0..raw_count {
            let offset = k * interval;
            let inst_start = start + offset;
            let inst_end = end + offset;
            if inst_start > w_start && inst_end <= w_end {
                let mut ev = patch.clone();
                ev.insert(
                    "id".into(),
                    RuntimeValue::Str(if raw_count == 1 {
                        base_id.clone()
                    } else {
                        format!("{}#{}", base_id, k + 1)
                    }),
                );
                ev.insert("occurrence_index".into(), RuntimeValue::Int(k + 1));
                ev.insert("start_tick".into(), RuntimeValue::Int(inst_start));
                ev.insert("end_tick".into(), RuntimeValue::Int(inst_end));
                ev.insert(
                    "temporal_status".into(),
                    RuntimeValue::Str("planned_future".into()),
                );
                expanded.push(RuntimeValue::Record(ev));
            }
        }
    }

    let mut rec = BTreeMap::new();
    rec.insert("count".into(), RuntimeValue::Int(expanded.len() as i128));
    rec.insert("events".into(), RuntimeValue::List(expanded));
    RuntimeValue::Record(rec)
}

fn exec_check_conflicts(preps: &BTreeMap<String, RuntimeValue>) -> RuntimeValue {
    let candidates = extract_events(preps.get("on"));
    let existing = extract_events(preps.get("against"));
    let actors_dir = match preps.get("with") {
        Some(RuntimeValue::Record(m)) => m.clone(),
        _ => BTreeMap::new(),
    };

    let mut invalid_roles = Vec::new();
    let mut overlaps = Vec::new();
    let mut unknown_places = 0i128;

    // Validate actor roles & place non-emptiness on every candidate instance.
    for cand in &candidates {
        let cid = ev_str(cand, "id");
        if ev_str(cand, "place").is_empty() {
            unknown_places += 1;
        }
        for (actor, role) in ev_participants(cand) {
            let allowed = actors_dir
                .get(&actor)
                .and_then(|v| match v {
                    RuntimeValue::Record(am) => am.get("allowed_roles"),
                    _ => None,
                })
                .and_then(|v| match v {
                    RuntimeValue::List(rs) => Some(rs),
                    _ => None,
                });
            let ok = match allowed {
                Some(rs) => rs
                    .iter()
                    .any(|r| matches!(r, RuntimeValue::Str(s) if s == &role)),
                None => false,
            };
            if !ok {
                invalid_roles.push(RuntimeValue::Str(format!("{}:{}:{}", cid, actor, role)));
            }
        }
    }

    // Check pairwise actor temporal overlap across existing future events + candidates.
    let mut all: Vec<BTreeMap<String, RuntimeValue>> = existing;
    all.extend(candidates);
    for i in 0..all.len() {
        for j in (i + 1)..all.len() {
            let a = &all[i];
            let b = &all[j];
            let a_s = ev_int(a, "start_tick");
            let a_e = ev_int(a, "end_tick");
            let b_s = ev_int(b, "start_tick");
            let b_e = ev_int(b, "end_tick");
            if a_s < b_e && b_s < a_e {
                let pa = ev_participants(a);
                let pb = ev_participants(b);
                for (act_a, _) in &pa {
                    if pb.iter().any(|(act_b, _)| act_b == act_a) {
                        overlaps.push(RuntimeValue::Str(format!(
                            "actor={} overlap {}[{},{}] vs {}[{},{}]",
                            act_a,
                            ev_str(a, "id"),
                            a_s,
                            a_e,
                            ev_str(b, "id"),
                            b_s,
                            b_e
                        )));
                    }
                }
            }
        }
    }

    let mut rec = BTreeMap::new();
    rec.insert(
        "invalid_role_count".into(),
        RuntimeValue::Int(invalid_roles.len() as i128),
    );
    rec.insert(
        "unknown_place_count".into(),
        RuntimeValue::Int(unknown_places),
    );
    rec.insert(
        "overlap_count".into(),
        RuntimeValue::Int(overlaps.len() as i128),
    );
    rec.insert("invalid_roles".into(), RuntimeValue::List(invalid_roles));
    rec.insert("overlaps".into(), RuntimeValue::List(overlaps));
    RuntimeValue::Record(rec)
}

fn exec_check_travel(preps: &BTreeMap<String, RuntimeValue>) -> RuntimeValue {
    let candidates = extract_events(preps.get("on"));
    let existing = extract_events(preps.get("with"));
    let places_map = match preps.get("over") {
        Some(RuntimeValue::Record(m)) => m.clone(),
        _ => BTreeMap::new(),
    };

    let mut all: Vec<BTreeMap<String, RuntimeValue>> = existing;
    all.extend(candidates);
    all.sort_by(|a, b| {
        (
            ev_int(a, "start_tick"),
            ev_int(a, "end_tick"),
            ev_str(a, "id"),
        )
            .cmp(&(
                ev_int(b, "start_tick"),
                ev_int(b, "end_tick"),
                ev_str(b, "id"),
            ))
    });

    let mut by_actor: BTreeMap<String, Vec<&BTreeMap<String, RuntimeValue>>> = BTreeMap::new();
    for ev in &all {
        for (actor, _) in ev_participants(ev) {
            by_actor.entry(actor).or_default().push(ev);
        }
    }

    let mut checked_legs = 0i128;
    let mut infeasible = Vec::new();
    for (actor, seq) in by_actor {
        for pair in seq.windows(2) {
            let e1 = pair[0];
            let e2 = pair[1];
            let p1 = ev_str(e1, "place");
            let p2 = ev_str(e2, "place");
            if p1 == p2 {
                continue;
            }
            checked_legs += 1;
            let Some(pv1) = places_map.get(p1) else {
                infeasible.push(RuntimeValue::Str(format!("unknown place '{}'", p1)));
                continue;
            };
            let Some(pv2) = places_map.get(p2) else {
                infeasible.push(RuntimeValue::Str(format!("unknown place '{}'", p2)));
                continue;
            };
            let (x1, y1, _, _) = extract_place_info(pv1);
            let (x2, y2, _, _) = extract_place_info(pv2);
            let manhattan = (x2 - x1).abs() + (y2 - y1).abs();
            let gap = ev_int(e2, "start_tick") - ev_int(e1, "end_tick");
            if manhattan > gap {
                let mut leg = BTreeMap::new();
                leg.insert("actor".into(), RuntimeValue::Str(actor.clone()));
                leg.insert(
                    "from_event".into(),
                    RuntimeValue::Str(ev_str(e1, "id").into()),
                );
                leg.insert(
                    "to_event".into(),
                    RuntimeValue::Str(ev_str(e2, "id").into()),
                );
                leg.insert("from_place".into(), RuntimeValue::Str(p1.into()));
                leg.insert("to_place".into(), RuntimeValue::Str(p2.into()));
                leg.insert("required_ticks".into(), RuntimeValue::Int(manhattan));
                leg.insert("available_gap_ticks".into(), RuntimeValue::Int(gap));
                infeasible.push(RuntimeValue::Record(leg));
            }
        }
    }

    let mut rec = BTreeMap::new();
    rec.insert("checked_leg_count".into(), RuntimeValue::Int(checked_legs));
    rec.insert(
        "infeasible_leg_count".into(),
        RuntimeValue::Int(infeasible.len() as i128),
    );
    rec.insert("infeasible_legs".into(), RuntimeValue::List(infeasible));
    RuntimeValue::Record(rec)
}

fn exec_schedule(
    direct_object: Option<&RuntimeValue>,
    preps: &BTreeMap<String, RuntimeValue>,
) -> RuntimeValue {
    let added = extract_events(direct_object);
    let mut future = extract_events(preps.get("into"));
    let past = extract_events(preps.get("with"));
    future.extend(added);
    future.sort_by(|a, b| {
        (
            ev_int(a, "start_tick"),
            ev_int(a, "end_tick"),
            ev_str(a, "id"),
        )
            .cmp(&(
                ev_int(b, "start_tick"),
                ev_int(b, "end_tick"),
                ev_str(b, "id"),
            ))
    });

    let mut rec = BTreeMap::new();
    rec.insert("past_digest".into(), RuntimeValue::Str(hash_events(&past)));
    rec.insert(
        "future_count".into(),
        RuntimeValue::Int(future.len() as i128),
    );
    rec.insert(
        "future_events".into(),
        RuntimeValue::List(future.into_iter().map(RuntimeValue::Record).collect()),
    );
    RuntimeValue::Record(rec)
}
