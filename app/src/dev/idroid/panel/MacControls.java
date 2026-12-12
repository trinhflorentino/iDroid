// SPDX-License-Identifier: GPL-3.0-or-later

package dev.idroid.panel;

import android.content.Context;
import android.graphics.Color;
import android.graphics.drawable.GradientDrawable;
import android.text.InputType;
import android.util.TypedValue;
import android.view.Gravity;
import android.view.KeyEvent;
import android.view.View;
import android.view.inputmethod.BaseInputConnection;
import android.view.inputmethod.EditorInfo;
import android.view.inputmethod.InputConnection;
import android.view.inputmethod.InputMethodManager;
import android.widget.FrameLayout;
import android.widget.HorizontalScrollView;
import android.widget.LinearLayout;
import android.widget.TextView;

import java.util.function.Supplier;

/**
 * Minimal desktop input overlay for macOS (Device.MAC): a floating keyboard toggle that opens
 * Android's soft keyboard (IME) and a compact Mac modifier bar (Esc, Tab, Ctrl, Opt, Cmd,
 * arrows, Spotlight), translating IME text and physical USB/Bluetooth KeyEvents into USB HID
 * keyboard usage page (0x07) packets over PanelLink.
 */
final class MacControls extends FrameLayout {
    // USB HID Keyboard/Keypad usage codes (page 0x07).
    private static final int HID_RETURN = 0x28;
    private static final int HID_ESCAPE = 0x29;
    private static final int HID_BACKSPACE = 0x2A;
    private static final int HID_TAB = 0x2B;
    private static final int HID_SPACE = 0x2C;
    private static final int HID_DELETE = 0x4C;
    private static final int HID_RIGHT = 0x4F;
    private static final int HID_LEFT = 0x50;
    private static final int HID_DOWN = 0x51;
    private static final int HID_UP = 0x52;
    private static final int HID_HOME = 0x4A;
    private static final int HID_PGUP = 0x4B;
    private static final int HID_END = 0x4D;
    private static final int HID_PGDN = 0x4E;
    private static final int HID_LCTRL = 0xE0;
    private static final int HID_LSHIFT = 0xE1;
    private static final int HID_LALT = 0xE2;
    private static final int HID_LGUI = 0xE3;

    private final Supplier<PanelLink> linkSupplier;
    private final InputSink inputSink;
    private final View keyBar;
    private final TextView toggleBtn;
    private TextView ctrlBtn, altBtn, cmdBtn;
    private boolean ctrlLatched, altLatched, cmdLatched;
    private boolean keyboardOpen;

    MacControls(Context context, Supplier<PanelLink> linkSupplier) {
        super(context);
        this.linkSupplier = linkSupplier;

        inputSink = new InputSink(context);
        addView(inputSink, new LayoutParams(1, 1, Gravity.TOP | Gravity.START));

        // Compact Mac modifier strip shown at top-center only while soft keyboard is open.
        HorizontalScrollView barScroll = new HorizontalScrollView(context);
        barScroll.setHorizontalScrollBarEnabled(false);
        LinearLayout bar = new LinearLayout(context);
        bar.setOrientation(LinearLayout.HORIZONTAL);
        bar.setGravity(Gravity.CENTER_VERTICAL);
        bar.setPadding(dp(6), dp(4), dp(6), dp(4));
        bar.setBackground(pill(0xCC1C1C1E, dp(16)));

        bar.addView(keyChip("Esc", v -> tapHid(HID_ESCAPE, false)));
        bar.addView(keyChip("Tab", v -> tapHid(HID_TAB, false)));
        ctrlBtn = keyChip("⌃", v -> toggleModifier(HID_LCTRL));
        altBtn = keyChip("⌥", v -> toggleModifier(HID_LALT));
        cmdBtn = keyChip("⌘", v -> toggleModifier(HID_LGUI));
        bar.addView(ctrlBtn);
        bar.addView(altBtn);
        bar.addView(cmdBtn);
        bar.addView(keyChip("←", v -> tapHid(HID_LEFT, false)));
        bar.addView(keyChip("↑", v -> tapHid(HID_UP, false)));
        bar.addView(keyChip("↓", v -> tapHid(HID_DOWN, false)));
        bar.addView(keyChip("→", v -> tapHid(HID_RIGHT, false)));
        bar.addView(keyChip("⌘Space", v -> {
            sendHid(HID_LGUI, true);
            tapHid(HID_SPACE, false);
            sendHid(HID_LGUI, false);
        }));
        bar.addView(keyChip("✕", v -> setKeyboardOpen(false)));
        barScroll.addView(bar);

        LayoutParams barLp = new LayoutParams(LayoutParams.WRAP_CONTENT, LayoutParams.WRAP_CONTENT,
                Gravity.TOP | Gravity.CENTER_HORIZONTAL);
        barLp.topMargin = dp(8);
        keyBar = barScroll;
        keyBar.setVisibility(GONE);
        addView(keyBar, barLp);

        // Unobtrusive floating keyboard button at bottom-right corner.
        toggleBtn = new TextView(context);
        toggleBtn.setText("⌨");
        toggleBtn.setTextSize(TypedValue.COMPLEX_UNIT_SP, 18);
        toggleBtn.setTextColor(0xFFF5F5F7);
        toggleBtn.setGravity(Gravity.CENTER);
        toggleBtn.setBackground(pill(0x991C1C1E, dp(20)));
        toggleBtn.setOnClickListener(v -> setKeyboardOpen(!keyboardOpen));
        LayoutParams btnLp = new LayoutParams(dp(44), dp(40), Gravity.BOTTOM | Gravity.END);
        btnLp.rightMargin = dp(14);
        btnLp.bottomMargin = dp(14);
        addView(toggleBtn, btnLp);
    }

    boolean isKeyboardOpen() {
        return keyboardOpen;
    }

    void setKeyboardOpen(boolean open) {
        keyboardOpen = open;
        keyBar.setVisibility(open ? VISIBLE : GONE);
        toggleBtn.setVisibility(open ? GONE : VISIBLE);
        InputMethodManager imm = getContext().getSystemService(InputMethodManager.class);
        if (open) {
            inputSink.requestFocus();
            if (imm != null) imm.showSoftInput(inputSink, InputMethodManager.SHOW_IMPLICIT);
        } else {
            releaseLatchedModifiers();
            if (imm != null) imm.hideSoftInputFromWindow(inputSink.getWindowToken(), 0);
            inputSink.clearFocus();
        }
    }

    /** Handles physical USB/Bluetooth keyboard KeyEvents. Returns true if consumed. */
    boolean handleKeyEvent(KeyEvent e) {
        int code = e.getKeyCode();
        if (code == KeyEvent.KEYCODE_VOLUME_UP || code == KeyEvent.KEYCODE_VOLUME_DOWN
                || code == KeyEvent.KEYCODE_BACK || code == KeyEvent.KEYCODE_HOME) {
            return false;
        }
        int action = e.getAction();
        if (action == KeyEvent.ACTION_MULTIPLE) {
            String chars = e.getCharacters();
            if (chars != null) {
                typeText(chars);
                return true;
            }
            return false;
        }
        if (action != KeyEvent.ACTION_DOWN && action != KeyEvent.ACTION_UP) return false;
        boolean down = action == KeyEvent.ACTION_DOWN;
        int usage = androidKeyToHid(code);
        if (usage != 0) {
            if (down && e.getRepeatCount() > 0 && isModifier(usage)) return true;
            sendHid(usage, down);
            if (!down && !isModifier(usage)) releaseLatchedModifiers();
            return true;
        }
        if (down) {
            int ch = e.getUnicodeChar();
            if (ch >= 0x20 && ch <= 0x7E) {
                typeChar((char) ch);
                return true;
            }
        }
        return false;
    }

    private void toggleModifier(int usage) {
        if (usage == HID_LCTRL) {
            ctrlLatched = !ctrlLatched;
            sendHid(HID_LCTRL, ctrlLatched);
            styleChip(ctrlBtn, ctrlLatched);
        } else if (usage == HID_LALT) {
            altLatched = !altLatched;
            sendHid(HID_LALT, altLatched);
            styleChip(altBtn, altLatched);
        } else if (usage == HID_LGUI) {
            cmdLatched = !cmdLatched;
            sendHid(HID_LGUI, cmdLatched);
            styleChip(cmdBtn, cmdLatched);
        }
    }

    private void releaseLatchedModifiers() {
        if (ctrlLatched) { ctrlLatched = false; sendHid(HID_LCTRL, false); styleChip(ctrlBtn, false); }
        if (altLatched) { altLatched = false; sendHid(HID_LALT, false); styleChip(altBtn, false); }
        if (cmdLatched) { cmdLatched = false; sendHid(HID_LGUI, false); styleChip(cmdBtn, false); }
    }

    private void sendHid(int usage, boolean down) {
        PanelLink link = linkSupplier.get();
        if (link != null && usage != 0) link.hidKey(PanelLink.PAGE_KEYBOARD, usage, down);
    }

    private void tapHid(int usage, boolean shift) {
        if (shift) sendHid(HID_LSHIFT, true);
        sendHid(usage, true);
        sendHid(usage, false);
        if (shift) sendHid(HID_LSHIFT, false);
        if (!isModifier(usage)) releaseLatchedModifiers();
    }

    private void typeText(CharSequence text) {
        for (int i = 0; i < text.length(); i++) typeChar(text.charAt(i));
    }

    private void typeChar(char c) {
        if (c == '\n' || c == '\r') { tapHid(HID_RETURN, false); return; }
        if (c == '\t') { tapHid(HID_TAB, false); return; }
        if (c == ' ') { tapHid(HID_SPACE, false); return; }
        if (c >= 'a' && c <= 'z') { tapHid(0x04 + (c - 'a'), false); return; }
        if (c >= 'A' && c <= 'Z') { tapHid(0x04 + (c - 'A'), true); return; }
        if (c >= '1' && c <= '9') { tapHid(0x1E + (c - '1'), false); return; }
        if (c == '0') { tapHid(0x27, false); return; }
        switch (c) {
            case '!': tapHid(0x1E, true); break;
            case '@': tapHid(0x1F, true); break;
            case '#': tapHid(0x20, true); break;
            case '$': tapHid(0x21, true); break;
            case '%': tapHid(0x22, true); break;
            case '^': tapHid(0x23, true); break;
            case '&': tapHid(0x24, true); break;
            case '*': tapHid(0x25, true); break;
            case '(': tapHid(0x26, true); break;
            case ')': tapHid(0x27, true); break;
            case '-': tapHid(0x2D, false); break;
            case '_': tapHid(0x2D, true); break;
            case '=': tapHid(0x2E, false); break;
            case '+': tapHid(0x2E, true); break;
            case '[': tapHid(0x2F, false); break;
            case '{': tapHid(0x2F, true); break;
            case ']': tapHid(0x30, false); break;
            case '}': tapHid(0x30, true); break;
            case '\\': tapHid(0x31, false); break;
            case '|': tapHid(0x31, true); break;
            case ';': tapHid(0x33, false); break;
            case ':': tapHid(0x33, true); break;
            case '\'': tapHid(0x34, false); break;
            case '"': tapHid(0x34, true); break;
            case '`': tapHid(0x35, false); break;
            case '~': tapHid(0x35, true); break;
            case ',': tapHid(0x36, false); break;
            case '<': tapHid(0x36, true); break;
            case '.': tapHid(0x37, false); break;
            case '>': tapHid(0x37, true); break;
            case '/': tapHid(0x38, false); break;
            case '?': tapHid(0x38, true); break;
            default: break;
        }
    }

    private static boolean isModifier(int usage) {
        return usage >= 0xE0 && usage <= 0xE7;
    }

    private static int androidKeyToHid(int code) {
        if (code >= KeyEvent.KEYCODE_A && code <= KeyEvent.KEYCODE_Z) return 0x04 + (code - KeyEvent.KEYCODE_A);
        if (code >= KeyEvent.KEYCODE_1 && code <= KeyEvent.KEYCODE_9) return 0x1E + (code - KeyEvent.KEYCODE_1);
        if (code >= KeyEvent.KEYCODE_F1 && code <= KeyEvent.KEYCODE_F12) return 0x3A + (code - KeyEvent.KEYCODE_F1);
        switch (code) {
            case KeyEvent.KEYCODE_0: return 0x27;
            case KeyEvent.KEYCODE_ENTER:
            case KeyEvent.KEYCODE_NUMPAD_ENTER: return HID_RETURN;
            case KeyEvent.KEYCODE_ESCAPE: return HID_ESCAPE;
            case KeyEvent.KEYCODE_DEL: return HID_BACKSPACE;
            case KeyEvent.KEYCODE_FORWARD_DEL: return HID_DELETE;
            case KeyEvent.KEYCODE_TAB: return HID_TAB;
            case KeyEvent.KEYCODE_SPACE: return HID_SPACE;
            case KeyEvent.KEYCODE_MINUS: return 0x2D;
            case KeyEvent.KEYCODE_EQUALS: return 0x2E;
            case KeyEvent.KEYCODE_LEFT_BRACKET: return 0x2F;
            case KeyEvent.KEYCODE_RIGHT_BRACKET: return 0x30;
            case KeyEvent.KEYCODE_BACKSLASH: return 0x31;
            case KeyEvent.KEYCODE_SEMICOLON: return 0x33;
            case KeyEvent.KEYCODE_APOSTROPHE: return 0x34;
            case KeyEvent.KEYCODE_GRAVE: return 0x35;
            case KeyEvent.KEYCODE_COMMA: return 0x36;
            case KeyEvent.KEYCODE_PERIOD: return 0x37;
            case KeyEvent.KEYCODE_SLASH: return 0x38;
            case KeyEvent.KEYCODE_CAPS_LOCK: return 0x39;
            case KeyEvent.KEYCODE_DPAD_RIGHT: return HID_RIGHT;
            case KeyEvent.KEYCODE_DPAD_LEFT: return HID_LEFT;
            case KeyEvent.KEYCODE_DPAD_DOWN: return HID_DOWN;
            case KeyEvent.KEYCODE_DPAD_UP: return HID_UP;
            case KeyEvent.KEYCODE_MOVE_HOME: return HID_HOME;
            case KeyEvent.KEYCODE_PAGE_UP: return HID_PGUP;
            case KeyEvent.KEYCODE_MOVE_END: return HID_END;
            case KeyEvent.KEYCODE_PAGE_DOWN: return HID_PGDN;
            case KeyEvent.KEYCODE_CTRL_LEFT: return HID_LCTRL;
            case KeyEvent.KEYCODE_SHIFT_LEFT: return HID_LSHIFT;
            case KeyEvent.KEYCODE_ALT_LEFT: return HID_LALT;
            case KeyEvent.KEYCODE_META_LEFT: return HID_LGUI;
            case KeyEvent.KEYCODE_CTRL_RIGHT: return 0xE4;
            case KeyEvent.KEYCODE_SHIFT_RIGHT: return 0xE5;
            case KeyEvent.KEYCODE_ALT_RIGHT: return 0xE6;
            case KeyEvent.KEYCODE_META_RIGHT: return 0xE7;
            default: return 0;
        }
    }

    private TextView keyChip(String label, OnClickListener click) {
        TextView tv = new TextView(getContext());
        tv.setText(label);
        tv.setTextSize(TypedValue.COMPLEX_UNIT_SP, 13);
        tv.setGravity(Gravity.CENTER);
        tv.setPadding(dp(10), dp(6), dp(10), dp(6));
        styleChip(tv, false);
        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.WRAP_CONTENT, LinearLayout.LayoutParams.WRAP_CONTENT);
        lp.leftMargin = dp(3);
        lp.rightMargin = dp(3);
        tv.setLayoutParams(lp);
        tv.setOnClickListener(click);
        return tv;
    }

    private void styleChip(TextView tv, boolean active) {
        tv.setTextColor(active ? Color.BLACK : 0xFFF5F5F7);
        tv.setBackground(pill(active ? 0xFF3DDC84 : 0xFF2C2C2E, dp(10)));
    }

    private GradientDrawable pill(int color, int radius) {
        GradientDrawable d = new GradientDrawable();
        d.setColor(color);
        d.setCornerRadius(radius);
        return d;
    }

    private int dp(int v) {
        return Math.round(TypedValue.applyDimension(TypedValue.COMPLEX_UNIT_DIP, v,
                getResources().getDisplayMetrics()));
    }

    /** Hidden focusable view receiving Android IME text commits and forwarding them to macOS. */
    private final class InputSink extends View {
        InputSink(Context context) {
            super(context);
            setFocusable(true);
            setFocusableInTouchMode(true);
        }

        @Override
        public boolean onCheckIsTextEditor() {
            return true;
        }

        @Override
        public InputConnection onCreateInputConnection(EditorInfo outAttrs) {
            outAttrs.inputType = InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_VARIATION_VISIBLE_PASSWORD
                    | InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS;
            outAttrs.imeOptions = EditorInfo.IME_FLAG_NO_FULLSCREEN | EditorInfo.IME_FLAG_NO_EXTRACT_UI
                    | EditorInfo.IME_ACTION_NONE;
            return new BaseInputConnection(this, false) {
                @Override
                public boolean commitText(CharSequence text, int newCursorPosition) {
                    if (text != null && text.length() > 0) typeText(text);
                    return true;
                }

                @Override
                public boolean deleteSurroundingText(int beforeLength, int afterLength) {
                    for (int i = 0; i < beforeLength; i++) tapHid(HID_BACKSPACE, false);
                    for (int i = 0; i < afterLength; i++) tapHid(HID_DELETE, false);
                    return true;
                }

                @Override
                public boolean sendKeyEvent(KeyEvent event) {
                    return handleKeyEvent(event) || super.sendKeyEvent(event);
                }
            };
        }
    }
}
