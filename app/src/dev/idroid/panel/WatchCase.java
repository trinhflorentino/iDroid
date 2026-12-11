// SPDX-License-Identifier: GPL-3.0-or-later

package dev.idroid.panel;

import android.content.Context;
import android.graphics.Canvas;
import android.graphics.LinearGradient;
import android.graphics.Paint;
import android.graphics.Path;
import android.graphics.RectF;
import android.graphics.Shader;
import android.os.SystemClock;
import android.view.Choreographer;
import android.view.HapticFeedbackConstants;
import android.view.MotionEvent;
import android.view.VelocityTracker;
import android.view.View;
import android.view.ViewConfiguration;

import java.util.function.Supplier;

/**
 * The watch around its panel (PanelView, under this view): the case, and on its right side
 * the Digital Crown and the side button, which are what this view takes touches for. The
 * crown turns under a finger moved along it, and goes on turning for a moment when the
 * finger leaves it moving; each detent is a tick of this device's vibrator, as the watch's
 * own crown ticks. A tap presses it, and a finger resting on it holds it down. The side
 * button is down for as long as a finger is on it.
 */
final class WatchCase extends View {
    /** Of the panel's width: the case around the panel, and how far the crown and the button stand out. */
    private static final float BEZEL = 0.075f, CROWN_OUT = 0.085f, BUTTON_OUT = 0.03f;
    /** Of the panel's height: where the crown and the button are, and how long. */
    private static final float CROWN_AT = 0.30f, CROWN_LONG = 0.20f, BUTTON_AT = 0.60f, BUTTON_LONG = 0.20f;
    /** A scroll event's units for a pixel the finger moves, of a panel drawn 1:1. */
    private static final float TURN_PER_PIXEL = 0.9f;
    /** Coasting: what is left of the speed after a frame, and the speed (pixels a second) it ends at. */
    private static final float COAST_KEEPS = 0.94f, COAST_ENDS = 40f;
    private static final long HOLD_MS = 350;

    private final PanelView panel;
    private final Supplier<PanelLink> link;
    private final RectF screen = new RectF(), body = new RectF(), crown = new RectF(), button = new RectF();
    private final RectF crownTouch = new RectF(), buttonTouch = new RectF();
    private final Path ring = new Path(), crownShape = new Path();
    private final Paint fill = new Paint(Paint.ANTI_ALIAS_FLAG), line = new Paint(Paint.ANTI_ALIAS_FLAG);
    private final int slop;

    private float turned;            // how far the crown has turned, in pixels of its surface
    private float detent;            // pixels between two ticks
    private int touching;            // 0 nothing, 1 the crown, 2 the side button
    private float lastY, moved;
    private boolean turning, held, buttonDown, crownDown;
    private long downAt;
    private VelocityTracker velocity;
    private float coast;             // pixels a second, while the crown goes on by itself
    private long coastAt;
    private final Runnable hold = () -> {
        if (touching == 1 && !turning && !held) {
            held = true;
            press(true);
        }
    };
    private final Choreographer.FrameCallback coasting = this::coast;

    WatchCase(Context context, PanelView panel, Supplier<PanelLink> link) {
        super(context);
        this.panel = panel;
        this.link = link;
        slop = ViewConfiguration.get(context).getScaledTouchSlop();
        line.setStyle(Paint.Style.STROKE);
        panel.onLayout(this::place);
    }

    /** The panel's place changed (its first frame, a turn of this device): everything goes around it. */
    private void place() {
        panel.screen(screen);
        float w = screen.width(), h = screen.height(), b = w * BEZEL;
        body.set(screen.left - b, screen.top - b, screen.right + b, screen.bottom + b);
        float crownTop = screen.top + h * (CROWN_AT - CROWN_LONG / 2), buttonTop = screen.top + h * (BUTTON_AT - BUTTON_LONG / 2);
        crown.set(body.right, crownTop, body.right + w * CROWN_OUT, crownTop + h * CROWN_LONG);
        button.set(body.right, buttonTop, body.right + w * BUTTON_OUT, buttonTop + h * BUTTON_LONG);
        // A finger is wider than either: from inside the case's edge to this screen's.
        crownTouch.set(body.right - b, crown.top - h * 0.06f, getWidth(), crown.bottom + h * 0.05f);
        buttonTouch.set(body.right - b, crownTouch.bottom, getWidth(), button.bottom + h * 0.08f);
        detent = Math.max(8f, h * 0.035f);
        ring.rewind();
        ring.setFillType(Path.FillType.EVEN_ODD);
        float outer = w * (PanelView.WATCH_CORNER + BEZEL), inner = w * PanelView.WATCH_CORNER;
        ring.addRoundRect(body, outer, outer, Path.Direction.CW);
        ring.addRoundRect(screen, inner, inner, Path.Direction.CW);
        crownShape.rewind();
        float r = crown.width() * 0.35f;
        crownShape.addRoundRect(crown, new float[] {0, 0, r, r, r, r, 0, 0}, Path.Direction.CW);
        postInvalidateOnAnimation();
    }

    @Override
    protected void onSizeChanged(int w, int h, int oldW, int oldH) {
        place();
    }

    @Override
    protected void onDraw(Canvas c) {
        if (screen.isEmpty()) return;
        // The case: brushed metal, lighter at the top left.
        fill.setShader(new LinearGradient(body.left, body.top, body.right, body.bottom,
                new int[] {0xFF4A4A4F, 0xFF2A2A2D, 0xFF1B1B1D}, null, Shader.TileMode.CLAMP));
        c.drawPath(ring, fill);
        line.setColor(0xFF5E5E63);
        line.setStrokeWidth(Math.max(1f, screen.width() * 0.004f));
        float outer = screen.width() * (PanelView.WATCH_CORNER + BEZEL);
        c.drawRoundRect(body, outer, outer, line);

        // The side button: a flat bar.
        fill.setShader(new LinearGradient(button.left, 0, button.right, 0, 0xFF2E2E31, buttonDown ? 0xFF2E2E31 : 0xFF57575C,
                Shader.TileMode.CLAMP));
        float inset = buttonDown ? button.width() * 0.5f : 0;
        float br = button.width() * 0.6f;
        c.drawRoundRect(button.left, button.top, button.right - inset, button.bottom, br, br, fill);

        // The crown: a knob with ridges across it, which move with it.
        c.save();
        if (crownDown) c.translate(-crown.width() * 0.25f, 0);
        fill.setShader(new LinearGradient(0, crown.top, 0, crown.bottom,
                new int[] {0xFF1E1E20, 0xFF6A6A70, 0xFF8A8A90, 0xFF6A6A70, 0xFF1E1E20},
                new float[] {0f, 0.3f, 0.5f, 0.7f, 1f}, Shader.TileMode.CLAMP));
        c.drawPath(crownShape, fill);
        c.clipPath(crownShape);
        float gap = crown.height() / 9f, shift = ((turned % gap) + gap) % gap;
        line.setStrokeWidth(Math.max(1f, gap * 0.22f));
        for (float y = crown.top - gap + shift; y < crown.bottom + gap; y += gap) {
            // Darker towards the ends: the knob is round.
            float edge = Math.abs((y - crown.centerY()) / (crown.height() / 2));
            line.setColor(edge > 0.75f ? 0xFF101012 : 0xFF2A2A2D);
            c.drawLine(crown.left + crown.width() * 0.18f, y, crown.right, y, line);
        }
        c.restore();
        fill.setShader(null);
    }

    // ---- touches ----

    @Override
    public boolean onTouchEvent(MotionEvent e) {
        switch (e.getActionMasked()) {
            case MotionEvent.ACTION_DOWN:
                touching = crownTouch.contains(e.getX(), e.getY()) ? 1 : buttonTouch.contains(e.getX(), e.getY()) ? 2 : 0;
                if (touching == 0) return false;  // the panel's
                getParent().requestDisallowInterceptTouchEvent(true);
                stopCoasting();
                if (touching == 2) {
                    buttonDown = true;
                    key(PanelLink.USAGE_POWER, true);
                    performHapticFeedback(HapticFeedbackConstants.VIRTUAL_KEY);
                } else {
                    lastY = e.getY();
                    moved = 0;
                    turning = held = false;
                    downAt = SystemClock.uptimeMillis();
                    velocity = VelocityTracker.obtain();
                    velocity.addMovement(e);
                    postDelayed(hold, HOLD_MS);
                }
                invalidate();
                return true;
            case MotionEvent.ACTION_MOVE:
                if (touching != 1) return touching != 0;
                velocity.addMovement(e);
                float dy = e.getY() - lastY;
                lastY = e.getY();
                moved += dy;
                if (!turning && !held && Math.abs(moved) > slop) {
                    turning = true;
                    removeCallbacks(hold);
                    dy = moved;  // what it took to tell is turned too
                }
                if (turning) turn(dy);
                return true;
            case MotionEvent.ACTION_UP:
            case MotionEvent.ACTION_CANCEL:
                if (touching == 2) {
                    buttonDown = false;
                    key(PanelLink.USAGE_POWER, false);
                } else if (touching == 1) {
                    removeCallbacks(hold);
                    if (held) {
                        press(false);
                    } else if (turning) {
                        velocity.computeCurrentVelocity(1000);
                        coast = velocity.getYVelocity();
                        if (Math.abs(coast) > COAST_ENDS * 4 && e.getActionMasked() == MotionEvent.ACTION_UP) {
                            coastAt = SystemClock.uptimeMillis();
                            Choreographer.getInstance().postFrameCallback(coasting);
                        } else {
                            coast = 0;
                        }
                    } else if (e.getActionMasked() == MotionEvent.ACTION_UP) {  // a tap: pressed and let go
                        press(true);
                        postDelayed(() -> press(false), 90);
                    }
                    if (velocity != null) velocity.recycle();
                    velocity = null;
                }
                boolean was = touching != 0;
                touching = 0;
                invalidate();
                return was;
            default:
                return touching != 0;
        }
    }

    /** The crown's surface moves `pixels` down under the finger: the watch scrolls the other way, as its own does. */
    private void turn(float pixels) {
        float before = turned;
        turned += pixels;
        if (Math.floor(before / detent) != Math.floor(turned / detent))
            performHapticFeedback(HapticFeedbackConstants.CLOCK_TICK);
        PanelLink l = link.get();
        float scale = panel.pixelScale();
        if (l != null && scale > 0) l.wheel(-pixels / scale * TURN_PER_PIXEL);
        invalidate();
    }

    private void coast(long frameNanos) {
        long now = SystemClock.uptimeMillis();
        float seconds = Math.min(0.05f, (now - coastAt) / 1000f);
        coastAt = now;
        turn(coast * seconds);
        coast *= (float) Math.pow(COAST_KEEPS, seconds * 60);
        if (Math.abs(coast) > COAST_ENDS) Choreographer.getInstance().postFrameCallback(coasting);
        else coast = 0;
    }

    private void stopCoasting() {
        coast = 0;
        Choreographer.getInstance().removeFrameCallback(coasting);
    }

    private void press(boolean down) {
        crownDown = down;
        key(PanelLink.USAGE_HOME, down);
        if (down) performHapticFeedback(HapticFeedbackConstants.VIRTUAL_KEY);
        invalidate();
    }

    private void key(int usage, boolean down) {
        PanelLink l = link.get();
        if (l != null) l.key(usage, down);
    }

    @Override
    protected void onDetachedFromWindow() {
        stopCoasting();
        removeCallbacks(hold);
        super.onDetachedFromWindow();
    }
}
