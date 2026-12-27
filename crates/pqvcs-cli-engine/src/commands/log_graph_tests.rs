use pqvcs_kernel::hash::{HashAlgorithm, ObjectId};

use super::{render_with_options, GraphNode, GraphRenderer, GraphStyle, NodeKind, RenderOptions};

fn id(tag: &[u8]) -> ObjectId {
    ObjectId::of_encoded(HashAlgorithm::Sha384, tag)
}

fn node(tag: &[u8], parents: &[&[u8]], is_wc: bool, label: &str) -> GraphNode {
    GraphNode {
        id: id(tag),
        parents: parents.iter().map(|p| id(p)).collect(),
        kind: if is_wc {
            NodeKind::WorkingCopy
        } else {
            NodeKind::Regular
        },
        has_conflict: false,
        row: label.to_owned(),
        details: Vec::new(),
    }
}

#[test]
fn incremental_graph_renderer_matches_batch_and_skips_intermediates() {
    let nodes = [
        node(b"m", &[b"a", b"b"], true, "merge"),
        node(b"b", &[b"r0"], false, "branch"),
        node(b"a", &[b"r0"], false, "main"),
        node(b"r0", &[], false, "root"),
    ];
    let opts = RenderOptions {
        style: GraphStyle::Unicode,
        use_color: true,
    };
    let mut streamed = String::new();
    let mut renderer = GraphRenderer::new(opts);
    for (idx, item) in nodes.iter().enumerate() {
        let is_last = idx + 1 == nodes.len();
        renderer.render_node(item, is_last, &mut streamed);
    }
    assert_eq!(streamed, render_with_options(&nodes, opts));

    // Skipping an intermediate node in a linear chain keeps the single lane intact.
    let mut linear = String::new();
    let mut lin_renderer = GraphRenderer::new(RenderOptions::ascii_plain());
    lin_renderer.render_node(&node(b"c2", &[b"c1"], true, "c2"), false, &mut linear);
    lin_renderer.skip_node(&id(b"c1"), &[id(b"c0")], &mut linear);
    lin_renderer.render_node(&node(b"c0", &[], false, "c0"), true, &mut linear);
    assert_eq!(linear, "@ c2\no c0\n");
}
