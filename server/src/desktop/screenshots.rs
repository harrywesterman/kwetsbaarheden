use std::{collections::BTreeMap, sync::LazyLock};

use base64::{Engine, engine::general_purpose::STANDARD};
use iced::{Element, Fill, Length, widget::markdown};
use regex::Regex;

use super::Message;

const PREFIX: &str = "data:image/jpeg;base64,";
const MAX_JPEG: usize = 96 * 1024;
const MAX_DIMENSION: u32 = 1200;

static IMAGE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?m)^(!\[[^\]\n]*\]\()(data:image/jpeg;base64,[A-Za-z0-9+/=]+)(\))$").unwrap()
});
static REFERENCE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?m)^(!\[[^\]\n]*\]\()(screenshot:[0-9]+)(\))$").unwrap());

pub fn for_editor(body: &str) -> (String, BTreeMap<String, String>) {
    let mut images = BTreeMap::new();
    let text = IMAGE.replace_all(body, |parts: &regex::Captures<'_>| {
        let id = format!("screenshot:{}", images.len() + 1);
        images.insert(id.clone(), parts[2].to_owned());
        format!("{}{id}{}", &parts[1], &parts[3])
    });
    (text.into_owned(), images)
}

pub fn for_storage(body: &str, images: &BTreeMap<String, String>) -> String {
    REFERENCE
        .replace_all(body, |parts: &regex::Captures<'_>| {
            images.get(&parts[2]).map_or_else(
                || parts[0].to_owned(),
                |url| format!("{}{url}{}", &parts[1], &parts[3]),
            )
        })
        .into_owned()
}

pub fn for_selection(body: &str) -> std::borrow::Cow<'_, str> {
    IMAGE.replace_all(body, "${1}screenshot${3}")
}

#[cfg(target_os = "macos")]
pub async fn pick() -> Result<Option<String>, String> {
    let Some(path) = super::macos::pick_image().await else {
        return Ok(None);
    };
    tokio::task::spawn_blocking(move || convert(&path))
        .await
        .map_err(|error| error.to_string())?
        .map(Some)
}

#[cfg(target_os = "macos")]
fn convert(path: &std::path::Path) -> Result<String, String> {
    let size = path.metadata().map_err(|error| error.to_string())?;
    if !size.is_file() || size.len() > 25 * 1024 * 1024 {
        return Err("Selecteer een afbeelding van maximaal 25 MB.".into());
    }
    let directory = tempfile::tempdir().map_err(|error| error.to_string())?;
    let path_out = directory.path().join("screenshot.jpg");
    for (dimension, quality) in [(MAX_DIMENSION, "75"), (MAX_DIMENSION, "55"), (1000, "50")] {
        let status = std::process::Command::new("/usr/bin/sips")
            .args(["-s", "format", "jpeg", "-s", "formatOptions", quality, "-Z"])
            .arg(dimension.to_string())
            .arg(path)
            .arg("--out")
            .arg(&path_out)
            .output()
            .map_err(|error| error.to_string())?;
        if !status.status.success() {
            return Err("Dit bestand kon niet als afbeelding worden geopend.".into());
        }
        let bytes = std::fs::read(&path_out).map_err(|error| error.to_string())?;
        if bytes.len() <= MAX_JPEG {
            return Ok(format!("{PREFIX}{}", STANDARD.encode(bytes)));
        }
    }
    Err("De afbeelding is te groot. Snijd het screenshot bij en probeer opnieuw.".into())
}

#[derive(Default)]
pub struct Document {
    pub items: Vec<markdown::Item>,
    images: BTreeMap<String, iced::widget::image::Handle>,
}

impl Document {
    pub fn parse(body: &str) -> Self {
        let items: Vec<_> = markdown::parse(body).collect();
        let images = items
            .iter()
            .filter_map(|item| match item {
                markdown::Item::Image { url, .. } => Some(url),
                _ => None,
            })
            .filter_map(|url| {
                jpeg(url).map(|bytes| (url.clone(), iced::widget::image::Handle::from_bytes(bytes)))
            })
            .collect();
        Self { items, images }
    }
}

impl<'a> markdown::Viewer<'a, Message> for Document {
    fn on_link_click(url: markdown::Uri) -> Message {
        Message::OpenSolutionLink(url)
    }

    fn code_block(
        &self,
        settings: markdown::Settings,
        _language: Option<&'a str>,
        code: &'a str,
        lines: &'a [markdown::Text],
    ) -> Element<'a, Message> {
        use iced::widget::{button, column, text};

        let code = code.trim_end_matches(['\r', '\n']);
        let block = markdown::code_block(settings, lines, Self::on_link_click);
        if code.is_empty() {
            return block;
        }
        column![
            block,
            button(text("Kopieer code").size(12))
                .padding([5, 9])
                .style(super::subtle_button)
                .on_press(Message::Copy(code.to_owned())),
        ]
        .spacing(4)
        .into()
    }

    fn image(
        &self,
        settings: markdown::Settings,
        url: &'a markdown::Uri,
        _title: &'a str,
        alt: &markdown::Text,
    ) -> Element<'a, Message> {
        if let Some(handle) = self.images.get(url) {
            return iced::widget::image(handle.clone())
                .width(Fill)
                .height(Length::Shrink)
                .into();
        }
        iced::widget::rich_text(alt.spans(settings.style))
            .on_link_click(Self::on_link_click)
            .into()
    }
}

fn jpeg(url: &str) -> Option<Vec<u8>> {
    let encoded = url.strip_prefix(PREFIX)?;
    if encoded.len() > MAX_JPEG.div_ceil(3) * 4 {
        return None;
    }
    let bytes = STANDARD.decode(encoded).ok()?;
    let reader =
        image::ImageReader::with_format(std::io::Cursor::new(&bytes), image::ImageFormat::Jpeg);
    let (width, height) = reader.into_dimensions().ok()?;
    (width <= MAX_DIMENSION && height <= MAX_DIMENSION).then_some(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn screenshots_survive_editing_and_render_as_local_images() {
        let image = image::RgbImage::new(4, 4);
        let mut bytes = Vec::new();
        image::codecs::jpeg::JpegEncoder::new(&mut bytes)
            .encode_image(&image)
            .unwrap();
        let body = format!(
            "# Voorbeeld\n\n![Screenshot]({PREFIX}{})\n",
            STANDARD.encode(bytes)
        );
        let (editable, images) = for_editor(&body);
        assert_eq!(editable, "# Voorbeeld\n\n![Screenshot](screenshot:1)\n");
        assert_eq!(for_storage(&editable, &images), body);
        assert_eq!(
            for_selection(&body),
            "# Voorbeeld\n\n![Screenshot](screenshot)\n"
        );
        assert_eq!(for_storage("# Alleen tekst", &images), "# Alleen tekst");
        assert_eq!(Document::parse(&body).images.len(), 1);
        assert!(
            Document::parse("![Extern](https://example.com/image.jpg)")
                .images
                .is_empty()
        );
    }
}
