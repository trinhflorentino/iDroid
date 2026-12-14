// SPDX-License-Identifier: GPL-3.0-or-later

package dev.idroid.panel;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Comparator;
import java.util.stream.Stream;

public final class PosterCacheTest {
    private static Path cache(Path dir, String type) throws Exception {
        Path db = dir.resolve("id/versions/0/scratch/SnapshotCache.cachedb");
        Path resources = db.resolve("PosterSnapshotCache.bundle/SnapshotBundles/id/Snapshot.pks/Resources");
        Files.createDirectories(resources);
        Files.write(resources.resolve("Composite.atx"), type.getBytes("US-ASCII"));
        return db;
    }

    public static void main(String[] args) throws Exception {
        Path root = Files.createTempDirectory("poster-cache");
        try {
            Path ext = root.resolve("private/var/mobile/Library/Application Support/"
                    + "PRBPosterExtensionDataStore/61/Extensions");
            Path mercury = ext.resolve("com.apple.MercuryPoster");
            Path gallery = cache(mercury.resolve("descriptors"), "AAPL");
            Path current = cache(mercury.resolve("configurations"), "AAPL");
            Path other = cache(ext.resolve("other/descriptors"), "AAPL");
            Path png = cache(ext.resolve("com.apple.WallpaperKit.CollectionsPoster/descriptors"), "PNG");
            Path settings = Files.createFile(current.getParent().getParent().resolve("settings"));
            Files.createSymbolicLink(mercury.resolve("descriptors/link"), ext.resolve("other/descriptors/id"));
            PosterCache.refresh(root.toFile());
            if (Files.exists(gallery) || Files.exists(current) || !Files.exists(other)
                    || !Files.exists(settings) || !Files.exists(png)) throw new AssertionError("cache scope");
            cache(mercury.resolve("descriptors"), "PNG");
            PosterCache.refresh(root.toFile());
            if (!Files.exists(gallery) || !Files.exists(gallery.resolveSibling("SnapshotCache.before-png")))
                throw new AssertionError("second boot");
        } finally {
            try (Stream<Path> paths = Files.walk(root)) {
                for (Path path : paths.sorted(Comparator.reverseOrder()).toArray(Path[]::new)) Files.delete(path);
            }
        }
    }
}
