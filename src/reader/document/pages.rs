//! Random access to a document's page tree.

use super::*;
use crate::reader::ocg::{OptionalContent, optional_content};
use crate::reader::page_labels::{PageLabelRange, page_label_ranges};

/// Page geometry and optional display label, without page content.
#[derive(Clone, Debug, PartialEq)]
#[non_exhaustive]
pub struct PageInfo {
    /// Unrotated media box width in default user space.
    pub width: f32,
    /// Unrotated media box height in default user space.
    pub height: f32,
    /// Clockwise rotation in degrees, normalised to 0, 90, 180 or 270.
    pub orientation: u16,
    /// Label at the original document index, when `/PageLabels` is present.
    pub label: Option<String>,
}

/// Reusable, zero-based page index over a borrowed PDF.
///
/// Opening walks the page dictionaries once. Content streams and resources
/// are decoded only for requested pages. The underlying object cache is
/// shared across reads. A malformed page tree can still prevent opening.
pub struct PageReader<'a> {
    reader: DocumentReader<'a>,
    leaves: Vec<ObjectId>,
    labels: Option<Vec<PageLabelRange>>,
    visibility: Option<Option<OptionalContent>>,
}

impl<'a> PageReader<'a> {
    /// Index the pages of an in-memory PDF.
    pub fn open(input: &'a [u8]) -> Result<Self, PdfError> {
        Self::from_reader(DocumentReader::open(input)?)
    }

    /// Reuse an opened document and its cached objects.
    pub fn from_reader(mut reader: DocumentReader<'a>) -> Result<Self, PdfError> {
        // Catalog → /Pages reference.
        let root_id = reader.xref.root()?;
        let catalog = reader.resolve(root_id)?;
        let Object::Dict(catalog) = catalog else {
            return Err(PdfError::other(format!(
                "PDF reader: /Root must be a dictionary (got {catalog:?})"
            )));
        };
        let pages_ref = catalog
            .entries()
            .iter()
            .find(|(k, _)| k == "Pages")
            .map(|(_, v)| v.clone())
            .ok_or_else(|| PdfError::other("PDF reader: catalog missing /Pages"))?;
        let Object::Reference(pages_root_id) = pages_ref else {
            return Err(PdfError::other(format!(
                "PDF reader: catalog /Pages must be an indirect reference (got {pages_ref:?})"
            )));
        };

        // Walk the /Pages tree depth-first into a flat list of Page leaf
        // ids.
        let mut leaves = Vec::new();
        walk_pages_tree(&mut reader, pages_root_id, &mut leaves)?;
        if leaves.is_empty() {
            return Err(PdfError::other(
                "PDF reader: /Pages tree contained no Page leaves",
            ));
        }

        // Missing or malformed display metadata need not prevent rendering.
        let labels = if catalog.entries().iter().any(|(k, _)| k == "PageLabels") {
            page_label_ranges(&mut reader).unwrap_or_default()
        } else {
            None
        };
        Ok(Self {
            reader,
            leaves,
            labels,
            visibility: None,
        })
    }

    /// Actual number of leaf pages, independent of the declared `/Count`.
    pub fn page_count(&self) -> usize {
        self.leaves.len()
    }

    fn id(&self, index: usize) -> Result<ObjectId, PdfError> {
        self.leaves.get(index).copied().ok_or_else(|| {
            PdfError::other(format!(
                "PDF reader: page index {index} out of range for {} pages",
                self.page_count()
            ))
        })
    }

    fn describe(&mut self, index: usize) -> Result<(Dict, PageInfo), PdfError> {
        let page_id = self.id(index)?;
        let label = self.labels.as_ref().map(|ranges| {
            let i = index as i64;
            let end = ranges.partition_point(|r| r.start_index <= i);
            match ranges[..end].last() {
                Some(range) => range.label_at(i - range.start_index),
                None => (index + 1).to_string(),
            }
        });
        let reader = &mut self.reader;
        let page_obj = reader.resolve(page_id)?;
        let Object::Dict(page_dict) = page_obj else {
            return Err(PdfError::other(format!(
                "PDF reader: page {page_id:?} is not a dict"
            )));
        };

        // /MediaBox is required for the leaf page or inherited from an
        // ancestor /Pages node (§7.7.3.4 — `MediaBox` is one of the four
        // inheritable page attributes alongside `Resources`, `CropBox`,
        // and `Rotate`). Walk the `/Parent` chain when the leaf omits it.
        let media_box = resolve_inheritable_attr(reader, &page_dict, "MediaBox")?
            .map(|o| reader.deref(o))
            .transpose()?;
        let (width, height) = match media_box {
            Some(Object::Array(items)) if items.len() == 4 => {
                let llx = number_to_f32(&reader.deref(items[0].clone())?)?;
                let lly = number_to_f32(&reader.deref(items[1].clone())?)?;
                let urx = number_to_f32(&reader.deref(items[2].clone())?)?;
                let ury = number_to_f32(&reader.deref(items[3].clone())?)?;
                ((urx - llx).abs(), (ury - lly).abs())
            }
            Some(other) => {
                return Err(PdfError::other(format!(
                    "PDF reader: /MediaBox must be a 4-array (got {other:?})"
                )));
            }
            None => {
                // No /MediaBox on the page or any ancestor — default to A4
                // portrait so the page object is still constructible.
                (595.0, 842.0)
            }
        };

        // /Rotate (§7.7.3.3 Table 30) — degrees clockwise, a multiple of
        // 90, inheritable. Normalise any multiple of 90 (incl. negative /
        // > 360 values some producers emit) into the canonical 0 / 90 /
        // 180 / 270 the scene `Page::orientation` carries; a non-multiple
        // of 90 is malformed and left at the default 0.
        let orientation = if let Some(Object::Integer(deg)) =
            resolve_inheritable_attr(reader, &page_dict, "Rotate")?
                .map(|o| reader.deref(o))
                .transpose()?
            && deg % 90 == 0
        {
            deg.rem_euclid(360) as u16
        } else {
            0
        };

        Ok((
            page_dict,
            PageInfo {
                width,
                height,
                orientation,
                label,
            },
        ))
    }

    /// Inspect a page without parsing its drawing commands or resources.
    pub fn page_info(&mut self, index: usize) -> Result<PageInfo, PdfError> {
        self.describe(index).map(|(_, info)| info)
    }

    /// Decode one page, including its visible annotations.
    pub fn read_page(&mut self, index: usize) -> Result<Page, PdfError> {
        let (dict, info) = self.describe(index)?;
        // Read layer visibility once, only when painting is requested.
        let visibility = self
            .visibility
            .get_or_insert_with(|| optional_content(&mut self.reader).unwrap_or_default());
        decode_page(&mut self.reader, dict, info, visibility.as_ref())
    }

    /// Decode a selection into a scene with document metadata. Order,
    /// duplicates and original labels are preserved. An empty selection
    /// returns an empty page list. All indices are checked before decoding.
    pub fn read_pages(&mut self, indices: &[usize]) -> Result<Scene, PdfError> {
        for &i in indices {
            self.id(i)?;
        }
        self.scene(indices.iter().copied())
    }

    /// Decode every page in document order.
    pub fn read_all(&mut self) -> Result<Scene, PdfError> {
        self.scene(0..self.page_count())
    }

    fn scene(&mut self, indices: impl Iterator<Item = usize>) -> Result<Scene, PdfError> {
        let pages = indices
            .map(|i| self.read_page(i))
            .collect::<Result<Vec<_>, _>>()?;
        // /Info → Metadata.
        let metadata = if let Some(info_id) = self.reader.xref.info() {
            let info = self.reader.resolve(info_id)?;
            decode_metadata(info)?
        } else {
            Metadata::default()
        };

        Ok(Scene {
            pages: Some(pages),
            metadata,
            ..Scene::default()
        })
    }
}
