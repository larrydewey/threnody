import Observation
import SwiftUI
import UIKit

/// Files a contact offered in the open chat, too large for one message
/// (Appendix U): where each download is, by message id, the thumbnails
/// they came with, and what a tap on one does.
@MainActor @Observable final class Offers {
    var states: [UInt64: TransferState] = [:]
    var thumbs: [UInt64: UIImage] = [:]
    /// Offers known to have come without a thumbnail (not asked again).
    var thumbless: Set<UInt64> = []
    @ObservationIgnored var tap: (HistoryEntry) -> Void = { _ in }
}

private struct OffersKey: EnvironmentKey {
    static let defaultValue: Offers? = nil
}

extension EnvironmentValues {
    var offers: Offers? {
        get { self[OffersKey.self] }
        set { self[OffersKey.self] = newValue }
    }
}

/// How an offered file's download stands, after its size.
func offerText(_ s: TransferState, size: UInt64) -> String {
    let total = ByteCountFormatter.string(fromByteCount: Int64(min(size, UInt64(Int64.max))), countStyle: .file)
    switch s {
    case .idle: return "Tap to download · \(total)"
    case .waiting: return "Waiting for the sender… · tap to cancel"
    case let .fetching(received, all):
        let pct = all == 0 ? 100 : received * 100 / all
        return "Downloading… \(pct)% of \(total) · tap to cancel"
    case .noSpace: return "Not enough space for \(total) · tap to try again"
    case .unavailable: return "No longer available from the sender · tap to try again"
    case .failed: return "Didn't arrive intact · tap to try again"
    case .done: return "Downloaded"
    }
}

/// A message in a chat: who sent it (in groups), what it replies to, its
/// text (mentions by name, search matches marked), photos and files,
/// polls and lists, reactions, and when it was sent with its ticks.
/// Links in the text take taps, which `onLink` confirms before opening.
struct Bubble: View {
    let item: ChatItem
    /// The sender's name, above incoming group messages.
    let sender: String?
    let fromThisDevice: Bool
    let quoteAuthor: String?
    /// What we call each mentioned device, in order.
    let names: [String]
    /// The in-chat search, whose matches are marked.
    let query: String
    let revealed: Set<String>
    let persona: String?
    let onReveal: (HistoryEntry) -> Void
    let onOpen: (URL) -> Void
    let onLink: (TextLink) -> Void
    let onQuote: (QuoteInfo) -> Void
    let onReact: (ReactionInfo) -> Void
    /// Shows a card in full (Appendix V); a view-once card opens for good.
    var onCard: (HistoryEntry) -> Void = { _ in }
    /// Adds the person a contact card names; nil where that isn't offered.
    var onAddContact: ((String) -> Void)? = nil
    /// Our bubbles' colour: the chat theme's accent, or the app's.
    var accent: Color = .accentColor

    private var entry: HistoryEntry { item.first }

    var body: some View {
        let out = entry.outgoing
        HStack {
            if out { Spacer(minLength: 48) }
            VStack(alignment: out ? .trailing : .leading, spacing: 4) {
                VStack(alignment: .leading, spacing: 4) {
                    if let sender {
                        Text(sender).font(.caption.bold())
                            .foregroundStyle(out ? Color.white.opacity(0.9) : Color.accentColor)
                    }
                    if entry.forwarded {
                        Text("Forwarded").font(.caption2.italic()).opacity(0.8)
                    }
                    if let q = entry.quote { quote(q, out: out) }
                    content(out: out)
                    Text(meta)
                        .font(.caption2)
                        .foregroundStyle(out ? Color.white.opacity(0.8) : Color.secondary)
                        .frame(maxWidth: .infinity, alignment: .trailing)
                        .accessibilityLabel(meta.replacingOccurrences(of: "✓✓", with: "delivered")
                            .replacingOccurrences(of: "✓", with: "sent").replacingOccurrences(of: "👁️", with: "read"))
                }
                .padding(.horizontal, 12)
                .padding(.vertical, 8)
                .foregroundStyle(out ? Color.white : Color.primary)
                .background(out ? accent : Color(.secondarySystemBackground), in: RoundedRectangle(cornerRadius: 16))
                if !entry.reactions.isEmpty { reactions }
            }
            .fixedSize(horizontal: false, vertical: true)
            if !out { Spacer(minLength: 48) }
        }
    }

    @ViewBuilder private func content(out: Bool) -> some View {
        if item.entries.count > 1 {
            LazyVGrid(columns: [GridItem(.flexible(), spacing: 4), GridItem(.flexible(), spacing: 4)], spacing: 4) {
                ForEach(item.entries, id: \.self) { e in
                    FileContent(entry: e, caption: "", compact: true, revealed: revealed.contains(ChatItem.key(e)),
                                onReveal: { onReveal(e) }, onOpen: onOpen)
                }
            }
            .frame(maxWidth: 260)
            if !entry.text.isEmpty { Text(entry.text) }
        } else if entry.file != nil {
            FileContent(entry: entry, caption: entry.text, compact: false, revealed: revealed.contains(ChatItem.key(entry)),
                        onReveal: { onReveal(entry) }, onOpen: onOpen)
        } else if let card = entry.card {
            CardContent(card: card, out: out, onOpen: { onCard(entry) }, onAdd: onAddContact)
        } else if let poll = entry.poll {
            pollView(poll)
        } else if let list = entry.list {
            NavigationLink {
                ListEditorView(id: list, persona: persona)
            } label: {
                Label(entry.text.isEmpty ? "List" : entry.text, systemImage: "checklist").bold()
            }
            .buttonStyle(.plain)
        } else {
            Text(styled(out: out))
                .tint(out ? Color.white : Color.accentColor)
                .environment(\.openURL, OpenURLAction { url in
                    // Never straight to the browser: the chat asks first.
                    if let l = textLinks(text: url.absoluteString).first { onLink(l) }
                    return .handled
                })
                .frame(maxWidth: .infinity, alignment: .leading)
                .fixedSize(horizontal: false, vertical: true)
            if let p = entry.preview { LinkCard(preview: p, out: out, onLink: onLink) }
        }
    }

    /// The text with mentions by name (ours marked), links underlined and
    /// tappable, and search matches highlighted. Mentions and links are
    /// placed in Rust (`showMentions`, `textLinks`); the ranges are UTF-16,
    /// as NSRange is.
    private func styled(out: Bool) -> AttributedString {
        let shown = showMentions(text: entry.text, mentions: entry.mentions, names: names)
        var a = AttributedString(shown.text)
        for m in shown.mentions {
            guard let r = Range(NSRange(location: Int(m.start), length: Int(m.len)), in: a) else { continue }
            a[r].font = .body.bold()
            if m.mine { a[r].backgroundColor = (out ? Color.white : Color.accentColor).opacity(0.25) }
        }
        for l in textLinks(text: shown.text) {
            guard let r = Range(NSRange(location: Int(l.start), length: Int(l.len)), in: a),
                  let url = URL(string: l.url) else { continue }
            a[r].link = url
            a[r].underlineStyle = .single
        }
        if !query.isEmpty {
            for h in searchRanges(text: shown.text, query: query) {
                guard let r = Range(NSRange(location: Int(h.start), length: Int(h.len)), in: a) else { continue }
                a[r].backgroundColor = Color.yellow.opacity(0.7)
                a[r].foregroundColor = Color.black
            }
        }
        return a
    }

    private func quote(_ q: QuoteInfo, out: Bool) -> some View {
        Button { onQuote(q) } label: {
            HStack(spacing: 6) {
                Rectangle().fill(out ? Color.white.opacity(0.7) : Color.accentColor).frame(width: 3)
                VStack(alignment: .leading, spacing: 1) {
                    Text(quoteAuthor ?? "").font(.caption.bold())
                    Text(q.text.isEmpty ? "Deleted message" : q.text).font(.caption).lineLimit(2)
                }
                Spacer(minLength: 0)
            }
            .fixedSize(horizontal: false, vertical: true)
            .padding(6)
            .background((out ? Color.white : Color.primary).opacity(0.1), in: RoundedRectangle(cornerRadius: 8))
        }
        .buttonStyle(.plain)
        .accessibilityHint("Shows the message it replies to")
    }

    /// Polls are shown, not voted in, on iPhone.
    private func pollView(_ poll: PollInfo) -> some View {
        VStack(alignment: .leading, spacing: 4) {
            Text("📊 \(entry.text)").bold()
            ForEach(poll.options.indices, id: \.self) { i in
                HStack {
                    Text(poll.options[i].mine ? "✓ \(poll.options[i].text)" : poll.options[i].text)
                    Spacer()
                    Text("\(poll.options[i].votes)")
                }
                .font(.subheadline)
            }
            Text(poll.closed ? "Poll ended · \(poll.voters) voted" : "\(poll.voters) voted · vote from another device")
                .font(.caption2).opacity(0.8)
        }
    }

    private var reactions: some View {
        HStack(spacing: 4) {
            ForEach(entry.reactions, id: \.emoji) { r in
                Button { onReact(r) } label: {
                    Text(r.count > 1 ? "\(r.emoji) \(r.count)" : r.emoji)
                        .font(.caption)
                        .padding(.horizontal, 6)
                        .padding(.vertical, 2)
                        .background(r.mine ? Color.accentColor.opacity(0.25) : Color(.tertiarySystemFill), in: Capsule())
                }
                .buttonStyle(.plain)
                .accessibilityLabel("\(r.emoji), \(r.count)\(r.mine ? ", yours" : "")")
            }
        }
    }

    private var meta: String {
        var s = Date(ms: entry.atMs).formatted(date: .omitted, time: .shortened)
        if entry.edited { s += " · edited" }
        if entry.disappearing { s += " · ⏱" }
        guard entry.outgoing else { return s }
        // Sent from another of our devices: its ticks as that device
        // passed them on (the node decides; never a lone "sent").
        if !fromThisDevice { s += " · from your other device" }
        switch entry.tick {
        case .read: return s + " 👁️"
        case .delivered: return s + " ✓✓"
        case let .partial(delivered, recipients): return s + " ✓ \(delivered)/\(recipients)"
        case .sent: return s + " ✓"
        case .none: return s
        }
    }
}

/// A photo or file in a bubble. Photos are decoded small and off the main
/// thread, and refused when too large (they'd crash the app); sensitive
/// ones are covered until tapped. Tapping opens QuickLook, which plays
/// voice and video messages and offers Share and Save.
struct FileContent: View {
    let entry: HistoryEntry
    let caption: String
    /// In an album grid.
    let compact: Bool
    let revealed: Bool
    let onReveal: () -> Void
    let onOpen: (URL) -> Void
    @State private var image: UIImage?
    @State private var unshowable = false
    /// A file that turned out to be an image too large for QuickLook.
    @State private var refused = false
    /// A decrypted copy being shared, for a file QuickLook won't show:
    /// made only when Share is tapped, deleted when the share sheet goes.
    @State private var sharing: PlainShare?
    @Environment(\.offers) private var offers

    var body: some View {
        if let file = entry.file {
            let url = Media.resolve(file.location)
            let photo = file.clip == nil && isImageName(name: file.name)
            let label = fileLabel(name: file.name, sensitive: file.sensitive, caption: compact ? "" : caption, clip: file.clip)
            VStack(alignment: .leading, spacing: 6) {
                if url == nil, !entry.outgoing, let offers, let state = offers.states[entry.id] {
                    // Offered, too large for one message: its picture (never
                    // a sensitive file's) and how its download stands.
                    Button { offers.tap(entry) } label: {
                        VStack(alignment: .leading, spacing: 6) {
                            if !file.sensitive, let thumb = offers.thumbs[entry.id] {
                                Image(uiImage: thumb)
                                    .resizable()
                                    .scaledToFit()
                                    .frame(maxWidth: compact ? 128 : 240, maxHeight: compact ? 128 : 220)
                                    .clipShape(RoundedRectangle(cornerRadius: 10))
                                    .accessibilityHidden(true)
                            }
                            Label("\(label) · \(offerText(state, size: file.size))", systemImage: "arrow.down.circle")
                        }
                    }
                    .buttonStyle(.plain)
                } else if url == nil {
                    Label("\(label) · on another device", systemImage: "paperclip")
                } else if photo && file.sensitive && !revealed {
                    Button(action: onReveal) {
                        RoundedRectangle(cornerRadius: 10)
                            .fill(Color.black.opacity(0.85))
                            .frame(width: compact ? 120 : 220, height: compact ? 120 : 160)
                            .overlay(
                                Text("Sensitive photo. Tap to view")
                                    .font(.footnote).foregroundStyle(.white)
                                    .multilineTextAlignment(.center).padding(8)
                            )
                    }
                    .buttonStyle(.plain)
                } else if photo, let image, let url {
                    Button { openPlain(url, check: false) } label: {
                        Image(uiImage: image)
                            .resizable()
                            .scaledToFit()
                            .frame(maxWidth: compact ? 128 : 240, maxHeight: compact ? 128 : 320)
                            .clipShape(RoundedRectangle(cornerRadius: 10))
                    }
                    .buttonStyle(.plain)
                    .accessibilityLabel(label)
                    if !compact && !caption.isEmpty && !file.sensitive { Text(caption) }
                } else if photo && unshowable {
                    // Never handed to QuickLook, which would decode it whole.
                    Label("\(label) · Too large to preview", systemImage: "photo")
                    if let url { shareButton(url) }
                } else if photo {
                    RoundedRectangle(cornerRadius: 10)
                        .fill(Color.secondary.opacity(0.2))
                        .frame(width: compact ? 120 : 220, height: compact ? 120 : 160)
                        .overlay(ProgressView())
                } else if refused {
                    Label("\(label) · Too large to preview", systemImage: "paperclip")
                    if let url { shareButton(url) }
                } else if let url {
                    Button { open(url, clip: file.clip != nil) } label: {
                        Label(label, systemImage: file.clip == nil ? "paperclip" : (file.clip?.video == true ? "video" : "waveform"))
                    }
                    .buttonStyle(.plain)
                }
            }
            .task(id: "\(file.location ?? "")|\(revealed)") {
                guard photo, let url, !file.sensitive || revealed else { return }
                let side = compact ? 360 : 720
                let cg = try? await offMain { Media.thumbnail(url, maxSide: side) }
                if let cg = cg ?? nil {
                    image = UIImage(cgImage: cg)
                } else {
                    unshowable = true
                }
            }
            .sheet(item: $sharing) { s in
                ShareSheet(url: s.url).onDisappear { Media.dropPlain(s.url) }
            }
        }
    }

    /// Share, for a file QuickLook won't show: a decrypted copy is made
    /// only now (never just because the bubble appeared), and deleted once
    /// the share sheet closes.
    private func shareButton(_ url: URL) -> some View {
        Button {
            Task {
                guard let plain = try? await offMain({ try Media.plainCopy(url) }) else { return }
                sharing = PlainShare(url: plain)
            }
        } label: {
            Label("Share", systemImage: "square.and.arrow.up")
        }
    }

    /// Opens a file in QuickLook, unless its bytes are an image too large
    /// to decode, whatever its name says.
    private func open(_ url: URL, clip: Bool) {
        openPlain(url, check: !clip)
    }

    /// QuickLook and Share read files: a sealed one goes as a decrypted
    /// copy (`Media.plainCopy`), deleted when QuickLook closes, on lock and
    /// at start. With `check`, one whose bytes are an image too large to
    /// decode is refused (and offered for sharing) instead.
    private func openPlain(_ url: URL, check: Bool) {
        Task {
            guard let plain = try? await offMain({ try Media.plainCopy(url) }) else {
                refused = true
                return
            }
            var safe = true
            if check { safe = (try? await offMain { Media.previewable(plain) }) ?? false }
            if safe {
                onOpen(plain)
            } else {
                // Shared from a fresh copy if Share is tapped.
                Media.dropPlain(plain)
                refused = true
            }
        }
    }
}

/// A decrypted copy of a kept file, being shared.
struct PlainShare: Identifiable {
    let url: URL
    var id: URL { url }
}

/// The system share sheet for one file.
struct ShareSheet: UIViewControllerRepresentable {
    let url: URL

    func makeUIViewController(context: Context) -> UIActivityViewController {
        UIActivityViewController(activityItems: [url], applicationActivities: nil)
    }

    func updateUIViewController(_ controller: UIActivityViewController, context: Context) {}
}

/// A message's link card: picture, title, description and site. Tapping
/// it asks before opening, as the link itself does.
struct LinkCard: View {
    let preview: LinkPreviewInfo
    let out: Bool
    let onLink: (TextLink) -> Void

    var body: some View {
        let link = textLinks(text: preview.url).first
        Button { if let l = link { onLink(l) } } label: {
            VStack(alignment: .leading, spacing: 2) {
                if !preview.image.isEmpty {
                    RemotePicture(data: Data(preview.image), maxSide: 960) { image in
                        image.resizable().scaledToFill()
                            .frame(maxWidth: .infinity, maxHeight: 160).clipped()
                    } placeholder: {
                        EmptyView()
                    }
                }
                VStack(alignment: .leading, spacing: 2) {
                    if !preview.title.isEmpty { Text(preview.title).font(.subheadline.bold()).lineLimit(2) }
                    if !preview.description.isEmpty {
                        Text(preview.description).font(.caption).lineLimit(3).opacity(0.85)
                    }
                    Text(preview.site.isEmpty ? (link?.host ?? "") : preview.site).font(.caption2).opacity(0.7)
                }
                .padding(.horizontal, 10)
                .padding(.vertical, 6)
                .frame(maxWidth: .infinity, alignment: .leading)
            }
            .background((out ? Color.white : Color.primary).opacity(0.1), in: RoundedRectangle(cornerRadius: 8))
            .clipShape(RoundedRectangle(cornerRadius: 8))
        }
        .buttonStyle(.plain)
        .accessibilityLabel("Link preview: \(preview.title.isEmpty ? (link?.host ?? "") : preview.title)")
    }
}

/// Fetched pictures as card thumbnails.
enum LinkThumbnail {
    /// At most 400 points on the longer side, a JPEG within what a message
    /// carries; empty if it can't be made that small or isn't a picture.
    static func shrink(_ raw: Data) -> Data {
        // Decoded at that size, so a huge picture never decodes whole.
        guard !raw.isEmpty, let cg = Media.thumbnail(data: raw, maxSide: 400) else { return Data() }
        let small = UIImage(cgImage: cg)
        let limit = Int(maxPreviewImage())
        for q in [0.8, 0.65, 0.5, 0.35] {
            if let d = small.jpegData(compressionQuality: q), d.count <= limit { return d }
        }
        return Data()
    }
}
