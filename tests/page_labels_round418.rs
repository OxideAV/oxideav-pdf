//! Round-418 — page labels (ISO 32000-1 §12.4.2 Table 159).
//!
//! End-to-end fixture reproducing the §12.4.2 EXAMPLE tree — three
//! labelling ranges: lowercase Roman front matter, decimal body, and
//! a prefixed decimal appendix starting at `/St 8` — over a nine-page
//! document, plus number-tree `/Kids` indirection, a UTF-16BE `/P`
//! prefix, and the no-`/PageLabels` case.

use std::process::{Command, Stdio};

use oxideav_pdf::reader::{DocumentReader, PageLabelStyle, page_label_ranges, page_labels};

/// Assemble a classic-xref PDF from `(object_number, body)` pairs.
fn build_pdf(objects: &[(u32, String)]) -> Vec<u8> {
    let mut bytes: Vec<u8> = Vec::new();
    bytes.extend_from_slice(b"%PDF-1.5\n%\xE2\xE3\xCF\xD3\n");
    let max_id = objects.iter().map(|(n, _)| *n).max().unwrap_or(0);
    let mut offsets = vec![0u64; (max_id + 1) as usize];
    for (num, body) in objects {
        offsets[*num as usize] = bytes.len() as u64;
        bytes.extend_from_slice(format!("{num} 0 obj\n{body}\nendobj\n").as_bytes());
    }
    let xref_off = bytes.len() as u64;
    bytes.extend_from_slice(format!("xref\n0 {}\n", max_id + 1).as_bytes());
    bytes.extend_from_slice(b"0000000000 65535 f \n");
    for off in &offsets[1..] {
        bytes.extend_from_slice(format!("{off:010} 00000 n \n").as_bytes());
    }
    bytes
        .extend_from_slice(format!("trailer\n<< /Size {} /Root 1 0 R >>\n", max_id + 1).as_bytes());
    bytes.extend_from_slice(format!("startxref\n{xref_off}\n%%EOF\n").as_bytes());
    bytes
}

/// Nine-page document with the §12.4.2 EXAMPLE `/PageLabels`, split
/// across number-tree `/Kids` (root → two leaves).
fn fixture() -> Vec<(u32, String)> {
    let mut objects: Vec<(u32, String)> = vec![
        (
            1,
            "<< /Type /Catalog /Pages 2 0 R /PageLabels 12 0 R >>".into(),
        ),
        (
            2,
            format!(
                "<< /Type /Pages /Kids [{}] /Count 9 >>",
                (3..12)
                    .map(|n| format!("{n} 0 R"))
                    .collect::<Vec<_>>()
                    .join(" ")
            ),
        ),
    ];
    for n in 3..12u32 {
        objects.push((
            n,
            "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 100 100] /Resources << >> >>".into(),
        ));
    }
    objects.push((12, "<< /Kids [13 0 R 14 0 R] >>".into()));
    objects.push((
        13,
        "<< /Limits [0 4] /Nums [0 << /S /r >> 4 << /S /D >>] >>".into(),
    ));
    objects.push((
        14,
        "<< /Limits [7 7] /Nums [7 << /S /D /P (A-) /St 8 >>] >>".into(),
    ));
    objects
}

fn fixture_bytes() -> Vec<u8> {
    build_pdf(&fixture())
}

#[test]
fn spec_example_yields_expected_labels() {
    let pdf = fixture_bytes();
    let mut reader = DocumentReader::open(&pdf).expect("open");
    let labels = page_labels(&mut reader)
        .expect("page_labels")
        .expect("some");
    assert_eq!(
        labels,
        vec!["i", "ii", "iii", "iv", "1", "2", "3", "A-8", "A-9"]
    );
}

#[test]
fn ranges_surface_raw_table_159_fields() {
    let pdf = fixture_bytes();
    let mut reader = DocumentReader::open(&pdf).expect("open");
    let ranges = page_label_ranges(&mut reader)
        .expect("page_label_ranges")
        .expect("some");
    assert_eq!(ranges.len(), 3);
    assert_eq!(ranges[0].start_index, 0);
    assert_eq!(ranges[0].style, Some(PageLabelStyle::RomanLower));
    assert_eq!(ranges[1].start_index, 4);
    assert_eq!(ranges[1].style, Some(PageLabelStyle::Decimal));
    assert_eq!(ranges[2].start_index, 7);
    assert_eq!(ranges[2].prefix, "A-");
    assert_eq!(ranges[2].start_value, 8);
}

#[test]
fn utf16be_prefix_decodes() {
    // /P as a UTF-16BE hex string with BOM: "§" U+00A7 + "-".
    let objects: Vec<(u32, String)> = vec![
        (
            1,
            "<< /Type /Catalog /Pages 2 0 R /PageLabels << /Nums [0 << /S /D /P <FEFF00A7002D> >>] >> >>"
                .into(),
        ),
        (2, "<< /Type /Pages /Kids [3 0 R] /Count 1 >>".into()),
        (
            3,
            "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 100 100] >>".into(),
        ),
    ];
    let pdf = build_pdf(&objects);
    let mut reader = DocumentReader::open(&pdf).expect("open");
    let labels = page_labels(&mut reader)
        .expect("page_labels")
        .expect("some");
    assert_eq!(labels, vec!["\u{A7}-1"]);
}

#[test]
fn no_page_labels_entry_returns_none() {
    let pdf = build_pdf(&[
        (1, "<< /Type /Catalog /Pages 2 0 R >>".into()),
        (2, "<< /Type /Pages /Kids [3 0 R] /Count 1 >>".into()),
        (
            3,
            "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 100 100] >>".into(),
        ),
    ]);
    let mut reader = DocumentReader::open(&pdf).expect("open");
    assert!(page_labels(&mut reader).expect("page_labels").is_none());
    assert!(
        page_label_ranges(&mut reader)
            .expect("page_label_ranges")
            .is_none()
    );
}

#[test]
fn qpdf_check_accepts_page_label_fixture() {
    let ok = Command::new("qpdf").arg("--version").output().is_ok();
    if !ok {
        eprintln!("skipping: qpdf not on PATH");
        return;
    }
    let pdf = fixture_bytes();
    let dir = std::env::temp_dir();
    let path = dir.join(format!(
        "oxideav-pdf-page-labels-{}.pdf",
        std::process::id()
    ));
    std::fs::write(&path, &pdf).expect("temp pdf write");
    let status = Command::new("qpdf")
        .args(["--check", &path.to_string_lossy()])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .map(|s| s.success())
        .unwrap_or(false);
    let _ = std::fs::remove_file(&path);
    assert!(status, "qpdf --check rejected the page-label fixture");
}

#[test]
fn selected_pages_keep_their_original_labels_and_order() {
    let bytes = fixture_bytes();
    let mut reader =
        oxideav_pdf::PageReader::from_reader(DocumentReader::open(&bytes).unwrap()).unwrap();
    assert_eq!(reader.page_count(), 9);
    let selection = [8, 3, 5, 3];
    let pages = reader.read_pages(&selection).unwrap().pages.unwrap();
    for ((page, index), expected) in pages.iter().zip(selection).zip(["A-9", "iv", "2", "iv"]) {
        assert_eq!(page.label.as_deref(), Some(expected));
        assert_eq!(reader.page_info(index).unwrap().label, page.label);
    }
    assert_eq!(pages.len(), selection.len());
    let all = oxideav_pdf::read_pdf_to_scene(&bytes)
        .unwrap()
        .pages
        .unwrap();
    assert_eq!(all[7].label.as_deref(), Some("A-8"));
    assert!(reader.read_pages(&[]).unwrap().pages.unwrap().is_empty());
    assert!(reader.page_info(9).is_err());
    assert!(reader.read_page(usize::MAX).is_err());
}

#[test]
fn metadata_skips_content_and_selection_skips_unrequested_pages() {
    let mut objects = fixture();
    objects[2].1 = "<< /Type /Page /Parent 2 0 R /Contents false >>".into();
    let bytes = build_pdf(&objects);
    let mut reader = oxideav_pdf::PageReader::open(&bytes).unwrap();
    assert_eq!(reader.page_info(0).unwrap().height, 842.);
    assert!(reader.read_all().is_err());
    assert!(
        reader
            .read_pages(&[0, 9])
            .unwrap_err()
            .to_string()
            .contains("index 9")
    );
    assert_eq!(reader.read_pages(&[1, 2]).unwrap().pages.unwrap().len(), 2);
}

#[test]
fn indirect_inherited_geometry_and_content_array() {
    let data = "1 1 20 20 re f";
    let bytes = build_pdf(&[
        (1, "<< /Type /Catalog /Pages 2 0 R >>".into()),
        (
            2,
            "<< /Type /Pages /Kids 3 0 R /Count 99 /MediaBox 4 0 R /Rotate 5 0 R >>".into(),
        ),
        (3, "[7 0 R 8 0 R]".into()),
        (4, "[10 20 110 6 0 R]".into()),
        (5, "-90".into()),
        (6, "220.5".into()),
        (7, "<< /Type /Page /Parent 2 0 R /Contents 9 0 R >>".into()),
        (
            8,
            "<< /Type /Page /Parent 2 0 R /Rotate 0 /Contents null >>".into(),
        ),
        (9, "[10 0 R]".into()),
        (
            10,
            format!("<< /Length {} >>\nstream\n{data}\nendstream", data.len()),
        ),
    ]);
    let mut reader = oxideav_pdf::PageReader::open(&bytes).unwrap();
    assert_eq!(reader.page_count(), 2);
    let info = reader.page_info(0).unwrap();
    assert_eq!(
        (info.width, info.height, info.orientation, info.label),
        (100., 200.5, 270, None)
    );
    let p = reader.read_page(0).unwrap();
    assert_eq!((p.width, p.height, p.orientation), (100., 200.5, 270));
    assert!(!p.content.root.children.is_empty());
    assert_eq!(reader.read_page(1).unwrap().orientation, 0);
}

#[test]
fn large_start_numbers_have_bounded_display_labels() {
    for style in ["R", "a"] {
        let mut objects = fixture();
        objects[11].1 = format!("<< /Nums [1 << /S /{style} /St {} >>] >>", i64::MAX);
        let bytes = build_pdf(&objects);
        let mut reader = oxideav_pdf::PageReader::open(&bytes).unwrap();
        assert_eq!(reader.page_info(0).unwrap().label.as_deref(), Some("1"));
        assert_eq!(
            reader.page_info(8).unwrap().label,
            Some(i64::MAX.to_string())
        );
    }
}
