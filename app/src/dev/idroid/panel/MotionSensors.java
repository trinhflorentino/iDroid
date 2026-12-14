// SPDX-License-Identifier: GPL-3.0-or-later

package dev.idroid.panel;

import android.content.ContentResolver;
import android.content.Context;
import android.hardware.Sensor;
import android.hardware.SensorEvent;
import android.hardware.SensorEventListener;
import android.hardware.SensorManager;
import android.os.Build;
import android.os.Handler;
import android.os.HandlerThread;
import android.os.SystemClock;
import android.provider.Settings;
import android.view.Display;
import android.view.Surface;
import android.view.WindowManager;

/**
 * This phone's accelerometer, gyroscope and magnetometer as the iPhone's (kernel/hostlink.h):
 * each is on while iOS wants its samples, at the rate it wants them, and its samples go over the
 * panel link in iOS's terms. Android's and iOS's axes are the same (x to the right, y to the top
 * of the screen, z out of it); Android's accelerometer gives the force that holds the phone up in
 * m/s², iOS's the acceleration in g, the other way round. Gyroscope and magnetometer are the
 * uncalibrated ones where the phone has them: CoreMotion's gyro and magnetometer data are the
 * sensors' own, and its device motion takes the bias out itself.
 *
 * What the iPhone's motion coprocessor works out from them comes from Android's sensor fusion:
 * device motion (attitude from the game rotation vector, with the calibrated gyroscope's rotation
 * rate and the linear acceleration) and which way up the phone is held, from gravity.
 */
final class MotionSensors implements SensorEventListener {
    static final int ACCELEROMETER = 1, GYRO = 2, MAGNETOMETER = 3, DEVICE_MOTION = 4, ORIENTATION = 5;
    // 200 Hz: faster needs HIGH_SAMPLING_RATE_SENSORS (Android 12), and iOS asks 100 at most.
    private static final int FASTEST_US = 5000;
    private static final float G = SensorManager.GRAVITY_EARTH;

    private final Context context;
    private final SensorManager manager;
    private final ContentResolver resolver;
    private final PanelLink link;
    private final Sensor[] sensors = new Sensor[4];
    private final int[] micros = new int[6];  // what each is on at; 0: off
    private final HandlerThread thread = new HandlerThread("motion-sensors");
    private final Handler handler;

    MotionSensors(Context context, PanelLink link) {
        this.context = context;
        this.link = link;
        resolver = context.getContentResolver();
        manager = (SensorManager) context.getSystemService(Context.SENSOR_SERVICE);
        sensors[ACCELEROMETER] = manager.getDefaultSensor(Sensor.TYPE_ACCELEROMETER);
        sensors[GYRO] = first(Sensor.TYPE_GYROSCOPE_UNCALIBRATED, Sensor.TYPE_GYROSCOPE);
        sensors[MAGNETOMETER] = first(Sensor.TYPE_MAGNETIC_FIELD_UNCALIBRATED, Sensor.TYPE_MAGNETIC_FIELD);
        rotation = manager.getDefaultSensor(Sensor.TYPE_GAME_ROTATION_VECTOR);
        rate = manager.getDefaultSensor(Sensor.TYPE_GYROSCOPE);
        userAcceleration = manager.getDefaultSensor(Sensor.TYPE_LINEAR_ACCELERATION);
        gravity = sensors[ACCELEROMETER];
        thread.start();
        handler = new Handler(thread.getLooper());
    }

    private Sensor first(int type, int otherwise) {
        Sensor s = manager.getDefaultSensor(type);
        return s != null ? s : manager.getDefaultSensor(otherwise);
    }

    /** iOS wants a sample of `sensor` every `us` microseconds; 0: none. */
    synchronized void rate(int sensor, int us) {
        if (sensor < 1 || sensor > 5 || micros[sensor] == us) return;
        if (sensor == DEVICE_MOTION) {
            if (rotation == null) return;
            if (micros[sensor] != 0) manager.unregisterListener(motion);
            micros[sensor] = us;
            if (us == 0) return;
            int at = Math.max(us, FASTEST_US);
            manager.registerListener(motion, rotation, at, handler);
            if (rate != null) manager.registerListener(motion, rate, at, handler);
            if (userAcceleration != null) manager.registerListener(motion, userAcceleration, at, handler);
        } else if (sensor == ORIENTATION) {
            if (gravity == null) return;
            if (micros[sensor] != 0) manager.unregisterListener(orientation);
            micros[sensor] = us;
            held = 0;
            if (us != 0) manager.registerListener(orientation, gravity, SensorManager.SENSOR_DELAY_UI, handler);
        } else {
            if (sensors[sensor] == null) return;
            if (micros[sensor] != 0) manager.unregisterListener(this, sensors[sensor]);
            micros[sensor] = us;
            if (us != 0) manager.registerListener(this, sensors[sensor], Math.max(us, FASTEST_US), handler);
        }
    }

    /** All off: the link is gone (a new one says again what it wants). */
    synchronized void off() {
        manager.unregisterListener(this);
        manager.unregisterListener(motion);
        manager.unregisterListener(orientation);
        java.util.Arrays.fill(micros, 0);
    }

    void quit() {
        off();
        thread.quitSafely();
    }

    private int displayRotation() {
        Display d = null;
        if (Build.VERSION.SDK_INT >= 30) {
            try {
                d = context.getDisplay();
            } catch (UnsupportedOperationException ignored) {
                // Non-visual context; fall back to the default display below.
            }
        }
        if (d == null) {
            WindowManager wm = (WindowManager) context.getSystemService(Context.WINDOW_SERVICE);
            if (wm != null) d = wm.getDefaultDisplay();
        }
        return d != null ? d.getRotation() : Surface.ROTATION_0;
    }

    @Override
    public void onSensorChanged(SensorEvent e) {
        float[] v = e.values;
        // Sensor events are stamped on elapsedRealtimeNanos' clock, the link's is the
        // monotonic one (System.nanoTime), which stops while the phone sleeps.
        long nanos = e.timestamp - (SystemClock.elapsedRealtimeNanos() - System.nanoTime());
        int rot = displayRotation();
        float sx = MotionAxes.remapX(rot, v[0], v[1]);
        float sy = MotionAxes.remapY(rot, v[0], v[1]);
        Sensor s = e.sensor;
        if (s == sensors[ACCELEROMETER]) link.sensor(nanos, ACCELEROMETER, -sx / G, -sy / G, -v[2] / G);
        else if (s == sensors[GYRO]) link.sensor(nanos, GYRO, sx, sy, v[2]);
        else if (s == sensors[MAGNETOMETER]) link.sensor(nanos, MAGNETOMETER, sx, sy, v[2]);
    }

    @Override
    public void onAccuracyChanged(Sensor sensor, int accuracy) {
    }

    // Device motion: a sample with each attitude, with the latest rotation rate and user
    // acceleration (none if older than a tenth of a second: that sensor is not reporting).
    private final Sensor rotation, rate, userAcceleration;
    private final float[] lastRate = new float[3], lastAcceleration = new float[3];
    private long rateTime, accelerationTime;
    private final float[] quaternion = new float[4];
    private final SensorEventListener motion = new SensorEventListener() {
        @Override
        public void onSensorChanged(SensorEvent e) {
            // Keep cached rate and userAcceleration in natural sensor coordinates and
            // remap them with the same display rotation as the attitude when emitting,
            // so a live display rotation never mixes two coordinate frames in one sample.
            if (e.sensor == rate) {
                System.arraycopy(e.values, 0, lastRate, 0, 3);
                rateTime = e.timestamp;
                return;
            }
            if (e.sensor == userAcceleration) {
                // iOS's is in g, and the acceleration itself (Android's is the force).
                for (int i = 0; i < 3; ++i) lastAcceleration[i] = -e.values[i] / G;
                accelerationTime = e.timestamp;
                return;
            }
            int rot = displayRotation();
            SensorManager.getQuaternionFromVector(quaternion, e.values);  // w, x, y, z
            float[] m = new float[10];
            MotionAxes.remapQuaternion(rot, quaternion, m);
            if (Math.abs(e.timestamp - rateTime) < 100_000_000L) {
                m[4] = MotionAxes.remapX(rot, lastRate[0], lastRate[1]);
                m[5] = MotionAxes.remapY(rot, lastRate[0], lastRate[1]);
                m[6] = lastRate[2];
            }
            if (Math.abs(e.timestamp - accelerationTime) < 100_000_000L) {
                m[7] = MotionAxes.remapX(rot, lastAcceleration[0], lastAcceleration[1]);
                m[8] = MotionAxes.remapY(rot, lastAcceleration[0], lastAcceleration[1]);
                m[9] = lastAcceleration[2];
            }
            link.deviceMotion(e.timestamp - (SystemClock.elapsedRealtimeNanos() - System.nanoTime()), m);
        }

        @Override
        public void onAccuracyChanged(Sensor sensor, int accuracy) {
        }
    };

    void refreshOrientation() {
        handler.post(() -> reportOrientation = true);
    }

    // Which way up, sent on change or refresh. UIDeviceOrientation's numbers: 1 portrait,
    // 2 upside down, 3 landscape with the top to the left, 4 to the right, 5 face up, 6 face
    // down. Held up (gravity half or more in the screen's plane), the one whose way down is
    // nearest gravity's, kept until gravity is 60 degrees from it (15 past halfway to the next):
    // a phone held for reading leans back a long way. Lying (0.9 g across the screen): face up
    // or down. In between: what it was.
    private final Sensor gravity;
    private int held;  // what was sent last; 0: none since it was turned on
    private boolean reportOrientation;
    private final SensorEventListener orientation = new SensorEventListener() {
        @Override
        public void onSensorChanged(SensorEvent e) {
            int now = Settings.System.getInt(resolver, Settings.System.ACCELEROMETER_ROTATION, 0) == 0
                    ? 1 : MotionAxes.fromGravity(e.values, G, displayRotation(), held);
            if (now == 0 || (now == held && !reportOrientation)) return;
            reportOrientation = false;
            held = now;
            link.sensor(e.timestamp - (SystemClock.elapsedRealtimeNanos() - System.nanoTime()), ORIENTATION, now, 0, 0);
        }

        @Override
        public void onAccuracyChanged(Sensor sensor, int accuracy) {
        }
    };
}
