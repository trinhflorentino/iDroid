// SPDX-License-Identifier: GPL-3.0-or-later
package dev.idroid.panel;

import java.io.File;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;

public final class InstallJobsTest {
    static void check(boolean ok) { if (!ok) throw new AssertionError(); }

    static void write(File f, String data) throws IOException {
        Files.createDirectories(f.getParentFile().toPath());
        Files.write(f.toPath(), data.getBytes(StandardCharsets.UTF_8));
    }

    public static void main(String[] args) throws Exception {
        File home = Files.createTempDirectory("ipa-job-test").toFile();
        try {
            InstallJobs store = new InstallJobs(home);
            File staged = new File(store.inbox, "malformed.part");
            check(InstallJobs.payloadFile(staged, "iTunesMetadata.plist") == null);
            check(InstallJobs.payloadFile(staged, "Payload/Reader.app/Info.plist")
                    .equals(new File(staged, "Payload/Reader.app/Info.plist").getCanonicalFile()));
            for (String name : new String[]{"Payload/../.phase", "Payload/../Payload2/data", "Payload/../../other"}) {
                try {
                    InstallJobs.payloadFile(staged, name);
                    throw new AssertionError(name);
                } catch (IOException expected) { }
            }
            InstallJobs.Job large = new InstallJobs.Job(InstallJobs.newId(), "large.ipa");
            File failed = new File(store.inbox, large.id + ".part");
            write(new File(failed, "Payload/App.app/partial"), "partial");
            File badStatus = new File(home, "root/private/var/idroid/install-jobs/" + large.id + ".tmp");
            write(new File(badStatus, "busy"), "simulate unavailable status");
            try {
                store.fail(large, failed, "out of space");
                throw new AssertionError("expected a failed write");
            } catch (IOException expected) {
                check(!failed.exists());
            }
            InstallJobs.deletePart(badStatus);
            String first = InstallJobs.newId(), second = InstallJobs.newId();
            check(first.compareTo(second) < 0);
            InstallJobs.Job a = new InstallJobs.Job(first, "更新\nReader.ipa");
            InstallJobs.Job b = new InstallJobs.Job(second, "Reader.ipa");
            File source = new File(home, "Download/Reader.ipa");
            File part = new File(store.inbox, first + ".part");
            File pending = new File(store.inbox, second);
            File claim = new File(home, "root/private/var/mobile/Library/iDroidInstallTransactions/" + second);
            File rollback = new File(claim, ".previous/Info.plist");
            File receipt = new File(store.inbox, ".results/" + second);
            write(source, "original");
            write(new File(part, "Payload/tmp"), "partial");
            write(new File(pending, "Payload/Reader.app/Info.plist"), "app");
            a.bytes = 32768;
            store.save(a, "unpacking", "");
            store.save(b, "waiting", "");
            File legacy = new File(store.inbox, "20250101-123456-888.part");
            check(legacy.mkdirs() && legacy.setLastModified(10000));
            // A bundled Clip copy has no IPA history record. Only an abandoned part expires.
            File clipPart = new File(store.inbox, InstallJobs.newId() + ".part");
            File clip = new File(store.inbox, InstallJobs.newId());
            for (File dir : new File[]{clipPart, clip}) {
                write(new File(dir, "Payload/Clip.app/Clip"), "helper");
                check(dir.setLastModified(10000));
            }
            File unrelated = new File(store.inbox, "other.part");
            check(unrelated.mkdirs() && unrelated.setLastModified(10000));
            // Emulate another process reopening the host while iOS is still offline.
            store = new InstallJobs(home);
            store.recover();
            check(!part.exists() && !legacy.exists() && unrelated.exists() && pending.exists());
            check(!clipPart.exists() && new File(clip, "Payload/Clip.app/Clip").isFile());
            check(store.list().size() == 2);
            InstallJobs pad = new InstallJobs(new File(home, "pad"));
            pad.save(new InstallJobs.Job(second, "Tablet.ipa"), "queued", "");
            pad.recover();
            check(pad.list().size() == 1 && pad.list().get(0).stage.equals("interrupted"));
            check(store.list().get(0).stage.equals("waiting"));
            check(store.list().get(1).stage.equals("interrupted"));
            check(store.list().get(1).bytes == 32768 && store.list().get(1).name.equals("更新 Reader.ipa"));
            File phase = new File(pending, ".phase");
            write(phase, "restoring");
            check(store.list().get(0).stage.equals("waiting"));
            write(phase, "installed");
            check(store.list().get(0).stage.equals("waiting"));
            // The daemon moves the entire input out of the inbox before its first receipt.
            check(claim.mkdirs() && pending.renameTo(new File(claim, "input")));
            store.recover();
            check(store.list().get(0).stage.equals("waiting"));
            write(rollback, "keep");
            for (String stage : new String[]{"checking","moving","registering","restoring","recovery","restored"}) {
                write(receipt, stage + "\nmessage");
                InstallJobs.Job updated = store.list().get(0);
                check(updated.id.equals(second) && updated.stage.equals(stage) && updated.detail.equals("message"));
                check(updated.finished() == stage.equals("restored"));
                check(store.list().get(1).stage.equals("interrupted"));
            }
            InstallJobs.Job noResult = new InstallJobs.Job(InstallJobs.newId(), "missing.ipa");
            store.save(noResult, "waiting", "");
            check(store.list().get(0).stage.equals("unknown"));
            for (int i = 0; i < 35; i++) {
                InstallJobs.Job job = new InstallJobs.Job(InstallJobs.newId(), "test.ipa");
                store.save(job, "unpack_failed", "bad ZIP");
            }
            store.recover();
            check(rollback.exists() && receipt.exists() && source.exists());
            check(store.list().size() == 33);
            // Only the daemon retires a transaction. Its receipt survives until the next trim.
            InstallJobs.deletePart(claim);
            check(store.list().get(32).stage.equals("restored"));
            store.recover();
            check(store.list().size() == 32 && !receipt.exists());
            check(new String(Files.readAllBytes(source.toPath()), StandardCharsets.UTF_8).equals("original"));
            System.out.println("InstallJobsTest passed: offline, interruption, isolation, retention and cleanup");
        } finally {
            InstallJobs.deletePart(home);
        }
    }
}
