//! Shell-like arbitrary binary/n-ary split-tree workspace layout engine.
//!
//! Models Wirefin's four workspace panes (`Flows`, `Timeflow`, `Packet`, `Ai`) as a
//! composable horizontal/vertical split tree that supports arbitrary drag-to-dock
//! splits (Left / Right / Top / Bottom / Swap), transparent pruning of hidden or
//! floating panes, and JSON persistence inside `AppSettings`.

use serde::{Deserialize, Serialize};

/// Logical workspace panes participating in the tiling layout tree.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum PaneKind {
    Flows,
    Timeflow,
    Packet,
    Ai,
}

impl PaneKind {
    pub const ALL: [PaneKind; 4] = [
        PaneKind::Flows,
        PaneKind::Timeflow,
        PaneKind::Packet,
        PaneKind::Ai,
    ];

    pub fn display_label(self) -> &'static str {
        match self {
            PaneKind::Flows => "FLOWS",
            PaneKind::Timeflow => "TIMEFLOW",
            PaneKind::Packet => "Packet Inspector",
            PaneKind::Ai => "AI",
        }
    }
}

/// Split orientation of a container node.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum SplitAxis {
    /// Side-by-side (`h_resizable`).
    Horizontal,
    /// Top-to-bottom (`v_resizable`).
    Vertical,
}

/// Directional drop target when dragging one pane onto another.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DropZone {
    Left,
    Right,
    Top,
    Bottom,
    Swap,
}

/// Maps normalized pointer coordinates `(rx, ry)` inside a target pane (`0.0..=1.0`)
/// to a single unambiguous docking zone (VS Code / Zed / iTerm2 edge-band heuristic).
pub fn compute_drop_zone(rx: f32, ry: f32) -> DropZone {
    let rx = rx.clamp(0.0, 1.0);
    let ry = ry.clamp(0.0, 1.0);
    const EDGE_BAND: f32 = 0.28;
    let dl = rx;
    let dr = 1.0 - rx;
    let dt = ry;
    let db = 1.0 - ry;
    let min_d = dl.min(dr).min(dt).min(db);
    if min_d <= EDGE_BAND {
        if (min_d - dt).abs() < f32::EPSILON {
            DropZone::Top
        } else if (min_d - db).abs() < f32::EPSILON {
            DropZone::Bottom
        } else if (min_d - dl).abs() < f32::EPSILON {
            DropZone::Left
        } else {
            DropZone::Right
        }
    } else {
        DropZone::Swap
    }
}

/// Recursive workspace layout tree.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "kebab-case")]
pub enum LayoutNode {
    Leaf {
        pane: PaneKind,
    },
    Split {
        axis: SplitAxis,
        children: Vec<LayoutNode>,
    },
}

impl Default for LayoutNode {
    fn default() -> Self {
        Self::default_workspace()
    }
}

impl LayoutNode {
    /// Canonical 4-column Wirefin workspace: `FLOWS | TIMEFLOW | Packet | AI`.
    pub fn default_workspace() -> Self {
        Self::Split {
            axis: SplitAxis::Horizontal,
            children: vec![
                Self::Leaf {
                    pane: PaneKind::Flows,
                },
                Self::Leaf {
                    pane: PaneKind::Timeflow,
                },
                Self::Leaf {
                    pane: PaneKind::Packet,
                },
                Self::Leaf { pane: PaneKind::Ai },
            ],
        }
    }

    /// Returns `true` if `pane` appears anywhere inside this subtree.
    pub fn contains(&self, pane: PaneKind) -> bool {
        match self {
            Self::Leaf { pane: p } => *p == pane,
            Self::Split { children, .. } => children.iter().any(|c| c.contains(pane)),
        }
    }

    /// Guarantees every `PaneKind` appears exactly once (resilient to stale/hand-edited JSON).
    pub fn ensure_all_panes(&mut self) {
        let mut seen = Vec::new();
        self.dedup_leaves(&mut seen);
        self.normalize();
        for pane in PaneKind::ALL {
            if !self.contains(pane) {
                self.append_root(pane);
            }
        }
        self.normalize();
    }

    fn dedup_leaves(&mut self, seen: &mut Vec<PaneKind>) {
        match self {
            Self::Leaf { pane } => {
                if !seen.contains(pane) {
                    seen.push(*pane);
                }
            }
            Self::Split { children, .. } => {
                let mut kept = Vec::with_capacity(children.len());
                for mut child in std::mem::take(children) {
                    match &child {
                        Self::Leaf { pane } => {
                            if !seen.contains(pane) {
                                seen.push(*pane);
                                kept.push(child);
                            }
                        }
                        Self::Split { .. } => {
                            child.dedup_leaves(seen);
                            kept.push(child);
                        }
                    }
                }
                *children = kept;
            }
        }
    }

    fn append_root(&mut self, pane: PaneKind) {
        match self {
            Self::Split {
                axis: SplitAxis::Horizontal,
                children,
            } => children.push(Self::Leaf { pane }),
            other => {
                let prev = std::mem::replace(other, Self::Leaf { pane });
                *other = Self::Split {
                    axis: SplitAxis::Horizontal,
                    children: vec![prev, Self::Leaf { pane }],
                };
            }
        }
    }

    /// Returns a pruned clone containing only panes where `is_visible(pane)` is true.
    pub fn prune(&self, is_visible: impl Fn(PaneKind) -> bool + Copy) -> Option<Self> {
        match self {
            Self::Leaf { pane } => is_visible(*pane).then_some(Self::Leaf { pane: *pane }),
            Self::Split { axis, children } => {
                let mut next: Vec<Self> = Vec::with_capacity(children.len());
                for child in children {
                    if let Some(pruned) = child.prune(is_visible) {
                        match pruned {
                            Self::Split {
                                axis: child_axis,
                                children: grand_children,
                            } if child_axis == *axis => {
                                next.extend(grand_children);
                            }
                            other => next.push(other),
                        }
                    }
                }
                match next.len() {
                    0 => None,
                    1 => next.pop(),
                    _ => Some(Self::Split {
                        axis: *axis,
                        children: next,
                    }),
                }
            }
        }
    }

    /// Moves `src` onto `dst` according to `zone` (`Left`, `Right`, `Top`, `Bottom`, `Swap`).
    /// Returns `true` if the tree changed.
    pub fn move_pane(&mut self, src: PaneKind, dst: PaneKind, zone: DropZone) -> bool {
        if src == dst || !self.contains(src) || !self.contains(dst) {
            return false;
        }
        if zone == DropZone::Swap {
            self.swap_leaves(src, dst);
            return true;
        }
        let Some(mut without_src) = self.prune(|p| p != src) else {
            return false;
        };
        let (axis, insert_before) = match zone {
            DropZone::Left => (SplitAxis::Horizontal, true),
            DropZone::Right => (SplitAxis::Horizontal, false),
            DropZone::Top => (SplitAxis::Vertical, true),
            DropZone::Bottom => (SplitAxis::Vertical, false),
            DropZone::Swap => unreachable!(),
        };
        if !without_src.split_leaf(dst, src, axis, insert_before) {
            return false;
        }
        without_src.normalize();
        *self = without_src;
        true
    }

    fn swap_leaves(&mut self, a: PaneKind, b: PaneKind) {
        match self {
            Self::Leaf { pane } => {
                if *pane == a {
                    *pane = b;
                } else if *pane == b {
                    *pane = a;
                }
            }
            Self::Split { children, .. } => {
                for child in children {
                    child.swap_leaves(a, b);
                }
            }
        }
    }

    fn split_leaf(
        &mut self,
        target: PaneKind,
        incoming: PaneKind,
        axis: SplitAxis,
        insert_before: bool,
    ) -> bool {
        match self {
            Self::Leaf { pane } if *pane == target => {
                let first = if insert_before { incoming } else { target };
                let second = if insert_before { target } else { incoming };
                *self = Self::Split {
                    axis,
                    children: vec![Self::Leaf { pane: first }, Self::Leaf { pane: second }],
                };
                true
            }
            Self::Leaf { .. } => false,
            Self::Split { children, .. } => {
                for child in children {
                    if child.split_leaf(target, incoming, axis, insert_before) {
                        return true;
                    }
                }
                false
            }
        }
    }

    /// Collapses 1-child splits and flattens nested splits sharing the same axis.
    pub fn normalize(&mut self) {
        if let Self::Split { axis, children } = self {
            let my_axis = *axis;
            let mut flat = Vec::with_capacity(children.len());
            for mut child in std::mem::take(children) {
                child.normalize();
                match child {
                    Self::Split {
                        axis: c_axis,
                        children: c_children,
                    } if c_axis == my_axis => {
                        flat.extend(c_children);
                    }
                    Self::Split {
                        children: c_children,
                        ..
                    } if c_children.is_empty() => {}
                    other => flat.push(other),
                }
            }
            if flat.len() == 1 {
                *self = flat.pop().expect("len == 1");
            } else {
                *children = flat;
            }
        }
    }
}

/// Geometry of the floating AI Assistant window in logical viewport pixels.
///
/// When `x < 0.0` or `y < 0.0`, the UI auto-positions the floating window neatly
/// near the top-right of the workspace on first float.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct FloatingRect {
    pub x: f32,
    pub y: f32,
    pub width: f32,
    pub height: f32,
}

impl Default for FloatingRect {
    fn default() -> Self {
        Self {
            x: -1.0,
            y: -1.0,
            width: 390.0,
            height: 560.0,
        }
    }
}

impl FloatingRect {
    pub const MIN_W: f32 = 300.0;
    pub const MIN_H: f32 = 360.0;
    pub const MARGIN: f32 = 12.0;
    pub const TOP_SAFE: f32 = 44.0;
    pub const BOTTOM_SAFE: f32 = 32.0;

    /// Resolves an initial position if unset and clamps size + coordinates within the viewport.
    pub fn resolve_clamped(self, vw: f32, vh: f32) -> Self {
        let vw = vw.max(Self::MIN_W + Self::MARGIN * 2.0);
        let vh = vh.max(Self::MIN_H + Self::TOP_SAFE + Self::BOTTOM_SAFE);
        let max_w = (vw - Self::MARGIN * 2.0).max(Self::MIN_W);
        let max_h = (vh - Self::TOP_SAFE - Self::BOTTOM_SAFE).max(Self::MIN_H);
        let width = self.width.clamp(Self::MIN_W, max_w);
        let height = self.height.clamp(Self::MIN_H, max_h);

        let raw_x = if self.x < 0.0 {
            vw - width - Self::MARGIN * 1.5
        } else {
            self.x
        };
        let raw_y = if self.y < 0.0 {
            (Self::TOP_SAFE + 36.0).min(vh - height - Self::BOTTOM_SAFE)
        } else {
            self.y
        };

        let x = raw_x.clamp(Self::MARGIN, (vw - width - Self::MARGIN).max(Self::MARGIN));
        let y = raw_y.clamp(
            Self::TOP_SAFE,
            (vh - height - Self::BOTTOM_SAFE).max(Self::TOP_SAFE),
        );
        Self {
            x,
            y,
            width,
            height,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_layout_contains_all_panes_and_prunes_hidden() {
        let tree = LayoutNode::default_workspace();
        for p in PaneKind::ALL {
            assert!(tree.contains(p));
        }
        let visible = tree
            .prune(|p| matches!(p, PaneKind::Flows | PaneKind::Timeflow))
            .expect("should keep visible panes");
        assert_eq!(
            visible,
            LayoutNode::Split {
                axis: SplitAxis::Horizontal,
                children: vec![
                    LayoutNode::Leaf {
                        pane: PaneKind::Flows
                    },
                    LayoutNode::Leaf {
                        pane: PaneKind::Timeflow
                    },
                ],
            }
        );
    }

    #[test]
    fn vertical_and_horizontal_moves_produce_shell_like_nested_splits() {
        let mut tree = LayoutNode::default_workspace();
        // Drag Packet below Timeflow (classic Wireshark/shell stacked split)
        assert!(tree.move_pane(PaneKind::Packet, PaneKind::Timeflow, DropZone::Bottom));
        assert_eq!(
            tree,
            LayoutNode::Split {
                axis: SplitAxis::Horizontal,
                children: vec![
                    LayoutNode::Leaf {
                        pane: PaneKind::Flows
                    },
                    LayoutNode::Split {
                        axis: SplitAxis::Vertical,
                        children: vec![
                            LayoutNode::Leaf {
                                pane: PaneKind::Timeflow
                            },
                            LayoutNode::Leaf {
                                pane: PaneKind::Packet
                            },
                        ],
                    },
                    LayoutNode::Leaf { pane: PaneKind::Ai },
                ],
            }
        );

        // Drag AI to the left of Flows -> flattens cleanly into root Horizontal split
        assert!(tree.move_pane(PaneKind::Ai, PaneKind::Flows, DropZone::Left));
        match &tree {
            LayoutNode::Split {
                axis: SplitAxis::Horizontal,
                children,
            } => {
                assert_eq!(children.len(), 3);
                assert_eq!(children[0], LayoutNode::Leaf { pane: PaneKind::Ai });
                assert_eq!(
                    children[1],
                    LayoutNode::Leaf {
                        pane: PaneKind::Flows
                    }
                );
            }
            other => panic!("expected flattened horizontal root, got {other:?}"),
        }
    }

    #[test]
    fn swap_exchanges_two_panes_in_place() {
        let mut tree = LayoutNode::default_workspace();
        assert!(tree.move_pane(PaneKind::Flows, PaneKind::Ai, DropZone::Swap));
        assert_eq!(
            tree,
            LayoutNode::Split {
                axis: SplitAxis::Horizontal,
                children: vec![
                    LayoutNode::Leaf { pane: PaneKind::Ai },
                    LayoutNode::Leaf {
                        pane: PaneKind::Timeflow
                    },
                    LayoutNode::Leaf {
                        pane: PaneKind::Packet
                    },
                    LayoutNode::Leaf {
                        pane: PaneKind::Flows
                    },
                ],
            }
        );
    }

    #[test]
    fn ensure_all_panes_recovers_missing_and_duplicate_panes() {
        let mut partial = LayoutNode::Split {
            axis: SplitAxis::Horizontal,
            children: vec![
                LayoutNode::Leaf {
                    pane: PaneKind::Flows,
                },
                LayoutNode::Leaf {
                    pane: PaneKind::Flows,
                },
            ],
        };
        partial.ensure_all_panes();
        for p in PaneKind::ALL {
            assert!(partial.contains(p));
        }
    }

    #[test]
    fn floating_rect_auto_places_and_clamps_within_viewport() {
        let rect = FloatingRect::default().resolve_clamped(1440.0, 900.0);
        assert!(rect.x >= FloatingRect::MARGIN);
        assert!(rect.x + rect.width <= 1440.0 - FloatingRect::MARGIN + 0.01);
        assert!(rect.y >= FloatingRect::TOP_SAFE);
        assert!(rect.y + rect.height <= 900.0 - FloatingRect::BOTTOM_SAFE + 0.01);

        let offscreen = FloatingRect {
            x: 9999.0,
            y: 9999.0,
            width: 2000.0,
            height: 2000.0,
        }
        .resolve_clamped(1040.0, 640.0);
        assert!(offscreen.width <= 1040.0 - FloatingRect::MARGIN * 2.0 + 0.01);
        assert!(offscreen.x >= FloatingRect::MARGIN);
        assert!(offscreen.y >= FloatingRect::TOP_SAFE);
    }

    #[test]
    fn compute_drop_zone_maps_edges_and_center_cleanly() {
        assert_eq!(compute_drop_zone(0.5, 0.1), DropZone::Top);
        assert_eq!(compute_drop_zone(0.5, 0.9), DropZone::Bottom);
        assert_eq!(compute_drop_zone(0.1, 0.5), DropZone::Left);
        assert_eq!(compute_drop_zone(0.9, 0.5), DropZone::Right);
        assert_eq!(compute_drop_zone(0.5, 0.5), DropZone::Swap);
    }
}
