use chrono::{Days, NaiveDate};
use iced::{
    Color, Element,
    widget::{container, image, text, tooltip},
};
use tiny_skia::{
    GradientStop, LineCap, LineJoin, LinearGradient, Paint, PathBuilder, Pixmap, Point, SpreadMode,
    Stroke, Transform,
};

use super::Message;
use crate::protocol::{DailyCounts, FLEET_TREND_DAYS};

pub(super) const WIDTH: u32 = 96;
const HEIGHT: u32 = 26;
const SCALE: u32 = 3;
const INSET: f32 = 3.0;

pub(super) fn view(
    history: &[DailyCounts],
    today: NaiveDate,
    count: impl Fn(&DailyCounts) -> Option<u64>,
    color: Color,
) -> Element<'static, Message> {
    let start = today - Days::new(FLEET_TREND_DAYS - 1);
    let points: Vec<_> = history
        .iter()
        .filter_map(|row| {
            let date = NaiveDate::parse_from_str(&row.day, "%Y-%m-%d").ok()?;
            (start..=today)
                .contains(&date)
                .then_some((date, count(row)?))
        })
        .collect();
    let (label, chart): (String, Element<'static, Message>) = match points.as_slice() {
        [] => (
            "Nog geen dagmetingen beschikbaar".into(),
            container(text("Geen metingen").size(10).style(super::muted))
                .height(HEIGHT)
                .align_y(iced::alignment::Vertical::Center)
                .into(),
        ),
        [first, .., last] => (
            format!(
                "Laatste {FLEET_TREND_DAYS} dagen · {} metingen\n{} op {} → {} op {}",
                points.len(),
                first.1,
                first.0.format("%d-%m"),
                last.1,
                last.0.format("%d-%m")
            ),
            image(draw(&points, start, color))
                .width(WIDTH)
                .height(HEIGHT)
                .into(),
        ),
        [only] => (
            format!("1 dagmeting · {} op {}", only.1, only.0.format("%d-%m")),
            image(draw(&points, start, color))
                .width(WIDTH)
                .height(HEIGHT)
                .into(),
        ),
    };
    tooltip(chart, text(label).size(12), tooltip::Position::Bottom)
        .style(super::list_surface)
        .into()
}

fn draw(points: &[(NaiveDate, u64)], start: NaiveDate, color: Color) -> image::Handle {
    let mut pixmap = Pixmap::new(WIDTH * SCALE, HEIGHT * SCALE).unwrap();
    let scale = Transform::from_scale(SCALE as f32, SCALE as f32);
    let ink = |alpha| tiny_skia::Color::from_rgba(color.r, color.g, color.b, alpha).unwrap();
    let mut line = Paint {
        anti_alias: true,
        ..Paint::default()
    };
    line.set_color(ink(1.0));
    let stroke = Stroke {
        width: 1.65,
        line_cap: LineCap::Round,
        line_join: LineJoin::Round,
        ..Stroke::default()
    };
    let bottom = HEIGHT as f32 - INSET;
    let area = Paint {
        shader: LinearGradient::new(
            Point::from_xy(0.0, INSET),
            Point::from_xy(0.0, bottom),
            vec![
                GradientStop::new(0.0, ink(0.25)),
                GradientStop::new(1.0, ink(0.025)),
            ],
            SpreadMode::Pad,
            Transform::identity(),
        )
        .unwrap(),
        anti_alias: true,
        ..Paint::default()
    };
    let min = points.iter().map(|(_, value)| *value).min().unwrap();
    let max = points.iter().map(|(_, value)| *value).max().unwrap();
    let position = |&(day, value): &(NaiveDate, u64)| {
        let fraction =
            day.signed_duration_since(start).num_days() as f32 / (FLEET_TREND_DAYS - 1) as f32;
        let x = INSET + fraction * (WIDTH as f32 - 2.0 * INSET);
        let y = if min == max {
            HEIGHT as f32 / 2.0
        } else {
            bottom - (value - min) as f32 / (max - min) as f32 * (bottom - INSET)
        };
        Point::from_xy(x, y)
    };

    // Break the line on days without a published stand.
    for run in points.chunk_by(|a, b| a.0.succ_opt() == Some(b.0)) {
        let first = position(&run[0]);
        let mut last = first;
        if run.len() > 1 {
            let mut path = PathBuilder::new();
            path.move_to(first.x, first.y);
            for next in run[1..].iter().map(position) {
                path.line_to(next.x, next.y);
                last = next;
            }
            let trace = path.clone().finish().unwrap();
            path.line_to(last.x, bottom);
            path.line_to(first.x, bottom);
            path.close();
            pixmap.fill_path(
                &path.finish().unwrap(),
                &area,
                tiny_skia::FillRule::Winding,
                scale,
                None,
            );
            pixmap.stroke_path(&trace, &line, &stroke, scale, None);
        }
        let dot = PathBuilder::from_circle(last.x, last.y, 2.15).unwrap();
        pixmap.fill_path(&dot, &line, tiny_skia::FillRule::Winding, scale, None);
    }
    let rgba: Vec<_> = pixmap
        .pixels()
        .iter()
        .flat_map(|pixel| {
            let color = pixel.demultiply();
            [color.red(), color.green(), color.blue(), color.alpha()]
        })
        .collect();
    image::Handle::from_rgba(WIDTH * SCALE, HEIGHT * SCALE, rgba)
}
