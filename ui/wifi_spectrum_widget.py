#!/usr/bin/env python3
"""
Widgets Gráficos de Análise Espectral RF (2.4 / 5 / 6 GHz) e Monitoramento Ao Vivo Wi-Fi
Renderização 100% nativa em PyQt5 (QPainter) sem dependências externas (sem matplotlib/numpy).
"""

from typing import Any, Dict, List, Optional, Tuple

from PyQt5.QtCore import QPointF, QRectF, Qt
from PyQt5.QtGui import (
    QBrush,
    QColor,
    QFont,
    QLinearGradient,
    QPainter,
    QPainterPath,
    QPen,
)
from PyQt5.QtWidgets import QToolTip, QWidget

from core.wifi_diagnostic_engine import NearbyWifiNetwork, normalize_band


_SPECTRUM_PALETTE = [
    "#38bdf8",
    "#f59e0b",
    "#a78bfa",
    "#fb7185",
    "#2dd4bf",
    "#fb923c",
    "#818cf8",
    "#f472b6",
    "#60a5fa",
    "#eab308",
]


def _band_x_bounds(band: str) -> Tuple[float, float]:
    if band == "5 GHz":
        return 30.0, 173.0
    if band == "6 GHz":
        return -8.0, 242.0
    return -1.0, 15.5


def _channel_half_span(band: str, width_mhz: int) -> float:
    w = max(20, int(width_mhz or 20))
    if band == "2.4 GHz":
        return 4.0 if w >= 40 else 2.0
    # Em 5 GHz e 6 GHz cada canal é espaçado de 5 MHz (20 MHz = ±2 ch, 40 MHz = ±4 ch, 80 MHz = ±8 ch...)
    return max(2.0, (w / 5.0) / 2.0)


class WifiSpectrumWidget(QWidget):
    """
    Analisador gráfico interativo de espectro Wi-Fi por canais nas faixas 2.4 GHz, 5 GHz e 6 GHz.
    Desenha curvas gaussianas/trapezoidais proporcionais à largura de banda (20/40/80/160/320 MHz),
    regiões DFS, canais preferenciais (1/6/11 e PSC), melhor canal recomendado e tooltip ao passar o mouse.
    """

    def __init__(self, parent=None, is_dark: bool = True):
        super().__init__(parent)
        self.is_dark = is_dark
        self.active_band = "2.4 GHz"
        self.networks: List[NearbyWifiNetwork] = []
        self.recommendations: Dict[str, List[Dict[str, Any]]] = {}
        self._drawn_curves: List[Dict[str, Any]] = []
        self._hovered_bssid: str = ""
        self.setMouseTracking(True)
        self.setMinimumHeight(340)

    def set_theme(self, is_dark: bool):
        self.is_dark = is_dark
        self.update()

    def set_band(self, band: str):
        if band in ("2.4 GHz", "5 GHz", "6 GHz"):
            self.active_band = band
            self._hovered_bssid = ""
            self.update()

    def set_networks(
        self,
        networks: List[NearbyWifiNetwork],
        recommendations: Optional[Dict[str, List[Dict[str, Any]]]] = None,
    ):
        self.networks = list(networks or [])
        if recommendations is not None:
            self.recommendations = recommendations
        self._hovered_bssid = ""
        self.update()

    def export_png(self, filepath: str) -> bool:
        try:
            pix = self.grab()
            return pix.save(filepath, "PNG")
        except Exception:
            return False

    def _band_networks(self) -> List[NearbyWifiNetwork]:
        items: List[NearbyWifiNetwork] = []
        for net in self.networks:
            b = net.band or normalize_band(net.frequency_mhz, net.channel)
            if b == self.active_band and net.channel > 0:
                items.append(net)
        # Desenha mais fracos primeiro e conectado por último (por cima)
        items.sort(key=lambda n: (n.in_use, n.signal_dbm))
        return items

    def _x_for_chan(self, ch: float, plot_rect: QRectF) -> float:
        xmin, xmax = _band_x_bounds(self.active_band)
        ratio = (ch - xmin) / max(1.0, xmax - xmin)
        return plot_rect.left() + ratio * plot_rect.width()

    def _y_for_dbm(self, dbm: float, plot_rect: QRectF) -> float:
        clamped = max(-100.0, min(-20.0, float(dbm)))
        ratio = (clamped - (-100.0)) / 80.0
        return plot_rect.bottom() - ratio * plot_rect.height()

    def mouseMoveEvent(self, event):
        pos = event.pos()
        best_hit = None
        best_dist = 9999.0
        for entry in self._drawn_curves:
            net: NearbyWifiNetwork = entry["net"]
            left_x = entry["left_x"]
            right_x = entry["right_x"]
            peak_x = entry["peak_x"]
            peak_y = entry["peak_y"]
            base_y = entry["base_y"]
            if left_x - 6 <= pos.x() <= right_x + 6 and peak_y - 24 <= pos.y() <= base_y + 4:
                dist = abs(pos.x() - peak_x) + abs(pos.y() - peak_y) * 0.4
                if dist < best_dist:
                    best_dist = dist
                    best_hit = entry

        new_hover = best_hit["key"] if best_hit else ""
        if new_hover != self._hovered_bssid:
            self._hovered_bssid = new_hover
            self.update()

        if best_hit:
            net = best_hit["net"]
            status_txt = "Conectado" if net.in_use else "AP Vizinho"
            vendor_line = f"<br><b>Fabricante:</b> {net.vendor}" if net.vendor else ""
            tip = (
                f"<b>{net.ssid}</b> ({status_txt})<br>"
                f"<b>BSSID:</b> {net.bssid}{vendor_line}<br>"
                f"<b>Sinal:</b> {net.signal_dbm} dBm ({net.signal_pct}%)<br>"
                f"<b>Canal:</b> {net.channel} ({net.frequency_mhz} MHz • {net.channel_width_mhz} MHz)<br>"
                f"<b>Padrão:</b> {net.wifi_standard}<br>"
                f"<b>Segurança:</b> {net.security}"
            )
            QToolTip.showText(event.globalPos(), tip, self)
        else:
            QToolTip.hideText()
        super().mouseMoveEvent(event)

    def leaveEvent(self, event):
        if self._hovered_bssid:
            self._hovered_bssid = ""
            self.update()
        super().leaveEvent(event)

    def paintEvent(self, event):
        painter = QPainter(self)
        painter.setRenderHint(QPainter.Antialiasing, True)
        painter.setRenderHint(QPainter.TextAntialiasing, True)

        w = self.width()
        h = self.height()

        bg_col = QColor("#0b1220" if self.is_dark else "#f8fafc")
        panel_col = QColor("#111827" if self.is_dark else "#ffffff")
        border_col = QColor("#1f2937" if self.is_dark else "#cbd5e1")
        grid_col = QColor("#1e293b" if self.is_dark else "#e2e8f0")
        text_col = QColor("#e2e8f0" if self.is_dark else "#1e293b")
        muted_col = QColor("#94a3b8" if self.is_dark else "#64748b")
        accent_col = QColor("#38bdf8" if self.is_dark else "#0284c7")
        best_col = QColor("#10b981")

        painter.fillRect(0, 0, w, h, bg_col)

        plot_rect = QRectF(62, 42, max(120, w - 90), max(120, h - 92))
        painter.setBrush(panel_col)
        painter.setPen(QPen(border_col, 1))
        painter.drawRoundedRect(plot_rect, 8, 8)

        # Header interno
        painter.setFont(QFont("Segoe UI", 9, QFont.Bold))
        painter.setPen(text_col)
        band_nets = self._band_networks()
        hdr_title = f"Espectro RF — Faixa {self.active_band}  ({len(band_nets)} ponto(s) de acesso detectado(s))"
        painter.drawText(QRectF(plot_rect.left(), 10, plot_rect.width(), 24), Qt.AlignLeft | Qt.AlignVCenter, hdr_title)

        # Zonas DFS em 5 GHz
        if self.active_band == "5 GHz":
            dfs_fill = QColor(245, 158, 11, 22 if self.is_dark else 26)
            for start_c, end_c, label in ((50, 66, "UNII-2A (DFS)"), (98, 146, "UNII-2C (DFS)")):
                x1 = self._x_for_chan(start_c, plot_rect)
                x2 = self._x_for_chan(end_c, plot_rect)
                painter.fillRect(QRectF(x1, plot_rect.top() + 1, x2 - x1, plot_rect.height() - 2), dfs_fill)
                painter.setFont(QFont("Segoe UI", 7, QFont.Bold))
                painter.setPen(QColor("#f59e0b"))
                painter.drawText(QRectF(x1, plot_rect.top() + 4, x2 - x1, 16), Qt.AlignCenter, label)

        # Linhas horizontais de dBm (-90 a -30)
        dash_pen = QPen(grid_col, 1, Qt.DashLine)
        painter.setFont(QFont("Segoe UI", 8))
        for dbm in (-90, -80, -70, -60, -50, -40, -30):
            y = self._y_for_dbm(dbm, plot_rect)
            painter.setPen(dash_pen)
            painter.drawLine(QPointF(plot_rect.left(), y), QPointF(plot_rect.right(), y))
            painter.setPen(muted_col)
            painter.drawText(QRectF(4, y - 9, 52, 18), Qt.AlignRight | Qt.AlignVCenter, f"{dbm} dBm")

        # Ticks e marcações do eixo X por faixa
        if self.active_band == "2.4 GHz":
            ticks = list(range(1, 15))
            highlight_set = {1, 6, 11}
        elif self.active_band == "5 GHz":
            ticks = [36, 40, 44, 48, 52, 56, 60, 64, 100, 108, 116, 124, 132, 140, 149, 153, 157, 161, 165]
            highlight_set = {36, 40, 44, 48, 149, 153, 157, 161, 165}
        else:
            ticks = [5, 21, 37, 53, 69, 85, 101, 117, 133, 149, 165, 181, 197, 213, 229]
            highlight_set = set(ticks)

        for ch in ticks:
            x = self._x_for_chan(ch, plot_rect)
            is_hl = ch in highlight_set
            painter.setPen(QPen(grid_col, 1, Qt.DotLine))
            painter.drawLine(QPointF(x, plot_rect.top()), QPointF(x, plot_rect.bottom()))
            painter.setFont(QFont("Segoe UI", 8, QFont.Bold if is_hl else QFont.Normal))
            painter.setPen(accent_col if is_hl else muted_col)
            painter.drawText(QRectF(x - 16, plot_rect.bottom() + 6, 32, 18), Qt.AlignCenter, str(ch))

        painter.setFont(QFont("Segoe UI", 8, QFont.Bold))
        painter.setPen(muted_col)
        x_footer = (
            "Canais 2.4 GHz (Destaque em azul: canais sem sobreposição 1, 6 e 11)"
            if self.active_band == "2.4 GHz"
            else (
                "Canais 5 GHz (UNII-1 / DFS / UNII-3)"
                if self.active_band == "5 GHz"
                else "Canais 6 GHz (Canais PSC — Preferred Scanning Channels)"
            )
        )
        painter.drawText(QRectF(plot_rect.left(), h - 22, plot_rect.width(), 18), Qt.AlignCenter, x_footer)

        # Marcador de melhor canal recomendado
        band_recs = self.recommendations.get(self.active_band, [])
        if band_recs:
            best_rec = band_recs[0]
            best_ch = best_rec.get("channel", 0)
            if best_ch > 0:
                bx = self._x_for_chan(best_ch, plot_rect)
                painter.setPen(QPen(best_col, 1.5, Qt.DashDotLine))
                painter.drawLine(QPointF(bx, plot_rect.top() + 18), QPointF(bx, plot_rect.bottom()))
                badge_txt = f"★ Melhor: Ch {best_ch} ({best_rec.get('score', 0)}%)"
                bw = 132
                bx_rect = max(plot_rect.left() + 4, min(plot_rect.right() - bw - 4, bx - bw / 2))
                pill_rect = QRectF(bx_rect, 11, bw, 22)
                painter.setBrush(QColor("#065f46" if self.is_dark else "#d1fae5"))
                painter.setPen(QPen(best_col, 1))
                painter.drawRoundedRect(pill_rect, 6, 6)
                painter.setFont(QFont("Segoe UI", 8, QFont.Bold))
                painter.setPen(QColor("#6ee7b7" if self.is_dark else "#065f46"))
                painter.drawText(pill_rect, Qt.AlignCenter, badge_txt)

        # Desenho das curvas RF dentro do plot_rect
        self._drawn_curves.clear()
        if not band_nets:
            painter.setFont(QFont("Segoe UI", 10, QFont.Bold))
            painter.setPen(muted_col)
            painter.drawText(
                plot_rect,
                Qt.AlignCenter,
                f"Nenhum ponto de acesso detectado na faixa {self.active_band}.",
            )
            return

        painter.save()
        painter.setClipRect(plot_rect.adjusted(1, 1, -1, -1))
        base_y = plot_rect.bottom() - 1
        placed_labels: List[QRectF] = []

        for idx, net in enumerate(band_nets):
            half_span = _channel_half_span(self.active_band, net.channel_width_mhz)
            peak_x = self._x_for_chan(net.channel, plot_rect)
            left_x = self._x_for_chan(net.channel - half_span, plot_rect)
            right_x = self._x_for_chan(net.channel + half_span, plot_rect)
            peak_y = self._y_for_dbm(net.signal_dbm, plot_rect)

            key = f"{net.bssid}_{net.channel}_{idx}"
            is_hovered = key == self._hovered_bssid
            if net.in_use:
                base_hex = "#10b981"
            else:
                base_hex = _SPECTRUM_PALETTE[idx % len(_SPECTRUM_PALETTE)]
            line_col = QColor(base_hex)

            # Curva gaussiana suave usando 2 cubics
            path = QPainterPath()
            path.moveTo(left_x, base_y)
            span_l = max(8.0, peak_x - left_x)
            span_r = max(8.0, right_x - peak_x)
            path.cubicTo(
                left_x + span_l * 0.45, base_y,
                peak_x - span_l * 0.35, peak_y,
                peak_x, peak_y,
            )
            path.cubicTo(
                peak_x + span_r * 0.35, peak_y,
                right_x - span_r * 0.45, base_y,
                right_x, base_y,
            )

            fill_path = QPainterPath(path)
            fill_path.closeSubpath()

            grad = QLinearGradient(peak_x, peak_y, peak_x, base_y)
            c_top = QColor(line_col)
            c_top.setAlpha(135 if (net.in_use or is_hovered) else 72)
            c_bot = QColor(line_col)
            c_bot.setAlpha(12)
            grad.setColorAt(0.0, c_top)
            grad.setColorAt(1.0, c_bot)
            painter.fillPath(fill_path, QBrush(grad))

            pen_width = 3.0 if (net.in_use or is_hovered) else 1.8
            painter.setPen(QPen(line_col, pen_width))
            painter.drawPath(path)

            # Rótulo no pico evitando sobreposição grosseira
            short_ssid = (net.ssid[:16] + "…") if len(net.ssid) > 17 else net.ssid
            tag_txt = f"{'★ ' if net.in_use else ''}{short_ssid} ({net.signal_dbm})"
            lbl_w = max(86.0, len(tag_txt) * 6.3 + 12.0)
            lbl_h = 18.0
            lbl_x = max(plot_rect.left() + 4, min(plot_rect.right() - lbl_w - 4, peak_x - lbl_w / 2))
            lbl_y = max(plot_rect.top() + 20, peak_y - 22)
            lbl_rect = QRectF(lbl_x, lbl_y, lbl_w, lbl_h)

            for _ in range(5):
                if any(lbl_rect.intersects(prev) for prev in placed_labels):
                    lbl_y += 20
                    if lbl_y + lbl_h > base_y - 8:
                        lbl_y = max(plot_rect.top() + 20, peak_y - 22)
                        break
                    lbl_rect = QRectF(lbl_x, lbl_y, lbl_w, lbl_h)
                else:
                    break
            placed_labels.append(lbl_rect)

            tag_bg = QColor("#0f172a" if self.is_dark else "#ffffff")
            tag_bg.setAlpha(220)
            painter.setBrush(tag_bg)
            painter.setPen(QPen(line_col, 1.1))
            painter.drawRoundedRect(lbl_rect, 4, 4)
            painter.setFont(QFont("Segoe UI", 7, QFont.Bold))
            painter.setPen(text_col)
            painter.drawText(lbl_rect, Qt.AlignCenter, tag_txt)

            self._drawn_curves.append({
                "key": key,
                "net": net,
                "left_x": left_x,
                "right_x": right_x,
                "peak_x": peak_x,
                "peak_y": peak_y,
                "base_y": base_y,
            })

        painter.restore()


class WifiTimeSeriesWidget(QWidget):
    """
    Gráfico em tempo real das últimas 60 amostras de RSSI (dBm) e Latência RF até o Gateway (ms).
    """

    def __init__(self, parent=None, is_dark: bool = True):
        super().__init__(parent)
        self.is_dark = is_dark
        self.samples: List[Tuple[int, float]] = []
        self.max_samples = 60
        self.setMinimumHeight(210)

    def set_theme(self, is_dark: bool):
        self.is_dark = is_dark
        self.update()

    def clear(self):
        self.samples.clear()
        self.update()

    def add_sample(self, signal_dbm: int, ping_ms: float):
        self.samples.append((int(signal_dbm), max(0.0, float(ping_ms))))
        if len(self.samples) > self.max_samples:
            self.samples = self.samples[-self.max_samples:]
        self.update()

    def paintEvent(self, event):
        painter = QPainter(self)
        painter.setRenderHint(QPainter.Antialiasing, True)
        painter.setRenderHint(QPainter.TextAntialiasing, True)

        w = self.width()
        h = self.height()

        bg_col = QColor("#0b1220" if self.is_dark else "#f8fafc")
        panel_col = QColor("#111827" if self.is_dark else "#ffffff")
        border_col = QColor("#1f2937" if self.is_dark else "#cbd5e1")
        grid_col = QColor("#1e293b" if self.is_dark else "#e2e8f0")
        text_col = QColor("#e2e8f0" if self.is_dark else "#1e293b")
        muted_col = QColor("#94a3b8" if self.is_dark else "#64748b")
        rssi_col = QColor("#38bdf8" if self.is_dark else "#0284c7")
        ping_col = QColor("#f59e0b")

        painter.fillRect(0, 0, w, h, bg_col)
        plot_rect = QRectF(56, 34, max(120, w - 112), max(100, h - 56))
        painter.setBrush(panel_col)
        painter.setPen(QPen(border_col, 1))
        painter.drawRoundedRect(plot_rect, 8, 8)

        # Header resumo
        painter.setFont(QFont("Segoe UI", 8, QFont.Bold))
        if self.samples:
            rssis = [s[0] for s in self.samples]
            pings = [s[1] for s in self.samples if s[1] > 0]
            avg_p = (sum(pings) / len(pings)) if pings else 0.0
            hdr = (
                f"Monitor Contínuo ({len(self.samples)} amostras)  •  "
                f"RSSI Mín/Méd/Máx: {min(rssis)} / {int(round(sum(rssis)/len(rssis)))} / {max(rssis)} dBm  •  "
                f"Ping Gateway Méd: {avg_p:.1f} ms"
            )
        else:
            hdr = "Monitor Ao Vivo: clique em '📈 Monitor Ao Vivo' na barra superior para acompanhar RSSI e Ping RF."
        painter.setPen(text_col)
        painter.drawText(QRectF(plot_rect.left(), 6, plot_rect.width(), 22), Qt.AlignLeft | Qt.AlignVCenter, hdr)

        # Grade RSSI esquerda (-100 a -20 dBm)
        dash_pen = QPen(grid_col, 1, Qt.DashLine)
        painter.setFont(QFont("Segoe UI", 7))
        for dbm in (-90, -70, -50, -30):
            ratio = (dbm + 100.0) / 80.0
            y = plot_rect.bottom() - ratio * plot_rect.height()
            painter.setPen(dash_pen)
            painter.drawLine(QPointF(plot_rect.left(), y), QPointF(plot_rect.right(), y))
            painter.setPen(rssi_col)
            painter.drawText(QRectF(2, y - 8, 50, 16), Qt.AlignRight | Qt.AlignVCenter, f"{dbm} dBm")

        # Escala direita Ping (ms)
        max_ping = max([s[1] for s in self.samples] + [20.0])
        max_ping = max(20.0, min(500.0, max_ping * 1.2))
        for frac in (0.25, 0.5, 0.75, 1.0):
            y = plot_rect.bottom() - frac * plot_rect.height()
            painter.setPen(ping_col)
            painter.drawText(QRectF(plot_rect.right() + 4, y - 8, 48, 16), Qt.AlignLeft | Qt.AlignVCenter, f"{max_ping * frac:.0f} ms")

        if len(self.samples) < 1:
            return

        painter.save()
        painter.setClipRect(plot_rect.adjusted(1, 1, -1, -1))
        n = len(self.samples)
        step_x = plot_rect.width() / max(1, self.max_samples - 1)
        start_x = plot_rect.right() - (n - 1) * step_x

        rssi_pts: List[QPointF] = []
        ping_pts: List[QPointF] = []
        for i, (dbm, ping_ms) in enumerate(self.samples):
            x = start_x + i * step_x
            r_clamped = max(-100.0, min(-20.0, float(dbm)))
            ry = plot_rect.bottom() - ((r_clamped + 100.0) / 80.0) * plot_rect.height()
            rssi_pts.append(QPointF(x, ry))

            p_clamped = max(0.0, min(max_ping, ping_ms))
            py = plot_rect.bottom() - (p_clamped / max_ping) * plot_rect.height()
            ping_pts.append(QPointF(x, py))

        if len(rssi_pts) >= 2:
            r_path = QPainterPath()
            r_path.moveTo(rssi_pts[0])
            for pt in rssi_pts[1:]:
                r_path.lineTo(pt)
            fill_p = QPainterPath(r_path)
            fill_p.lineTo(rssi_pts[-1].x(), plot_rect.bottom())
            fill_p.lineTo(rssi_pts[0].x(), plot_rect.bottom())
            fill_p.closeSubpath()
            grad = QLinearGradient(0, plot_rect.top(), 0, plot_rect.bottom())
            c1 = QColor(rssi_col)
            c1.setAlpha(85)
            c2 = QColor(rssi_col)
            c2.setAlpha(8)
            grad.setColorAt(0.0, c1)
            grad.setColorAt(1.0, c2)
            painter.fillPath(fill_p, QBrush(grad))
            painter.setPen(QPen(rssi_col, 2.2))
            painter.drawPath(r_path)

            p_path = QPainterPath()
            p_path.moveTo(ping_pts[0])
            for pt in ping_pts[1:]:
                p_path.lineTo(pt)
            painter.setPen(QPen(ping_col, 1.8, Qt.DashLine))
            painter.drawPath(p_path)
        else:
            painter.setBrush(rssi_col)
            painter.setPen(Qt.NoPen)
            painter.drawEllipse(rssi_pts[0], 4, 4)

        painter.restore()

        # Legenda inferior
        painter.setFont(QFont("Segoe UI", 8))
        painter.setPen(rssi_col)
        painter.drawText(QRectF(plot_rect.left(), h - 20, 140, 16), Qt.AlignLeft | Qt.AlignVCenter, "━ RSSI (dBm)")
        painter.setPen(ping_col)
        painter.drawText(QRectF(plot_rect.left() + 130, h - 20, 160, 16), Qt.AlignLeft | Qt.AlignVCenter, "┅ Ping Gateway (ms)")
        painter.setPen(muted_col)
        painter.drawText(QRectF(plot_rect.right() - 180, h - 20, 180, 16), Qt.AlignRight | Qt.AlignVCenter, "Janela: últimos 60 ciclos")
