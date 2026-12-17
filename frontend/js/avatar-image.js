"use strict";

window.DayFlowAvatar = {
    async compress(file) {
        let source;
        let bitmap = null;
        let sourceUrl = "";
        let image = null;
        try {
            if (typeof window.createImageBitmap === "function") {
                bitmap = await window.createImageBitmap(file);
                source = bitmap;
            } else {
                sourceUrl = URL.createObjectURL(file);
                image = new Image();
                await new Promise((resolve, reject) => {
                    image.onload = resolve;
                    image.onerror = () => reject(
                        new Error("Foto profil tidak dapat dibaca.")
                    );
                    image.src = sourceUrl;
                });
                source = image;
            }

            const width = source.width || source.naturalWidth;
            const height = source.height || source.naturalHeight;
            if (!width || !height) {
                throw new Error("Foto profil tidak memiliki ukuran yang valid.");
            }

            const cropSize = Math.min(width, height);
            const cropX = Math.floor((width - cropSize) / 2);
            const cropY = Math.floor((height - cropSize) / 2);
            const canvas = document.createElement("canvas");
            canvas.width = 320;
            canvas.height = 320;
            const context = canvas.getContext("2d");
            if (!context) {
                throw new Error("Browser tidak dapat mengolah foto profil.");
            }
            context.imageSmoothingQuality = "high";
            context.drawImage(
                source,
                cropX,
                cropY,
                cropSize,
                cropSize,
                0,
                0,
                320,
                320
            );

            let blob = await new Promise(resolve =>
                canvas.toBlob(resolve, "image/webp", 0.82)
            );
            if (!blob || blob.type !== "image/webp") {
                blob = await new Promise(resolve =>
                    canvas.toBlob(resolve, "image/jpeg", 0.85)
                );
            }
            if (!blob || !/^image\/(webp|jpeg)$/.test(blob.type)) {
                throw new Error("Browser gagal mengompres foto profil.");
            }

            const extension = blob.type === "image/webp" ? "webp" : "jpg";
            return new File([blob], "avatar." + extension, {
                type: blob.type,
                lastModified: Date.now()
            });
        } finally {
            if (bitmap) {
                bitmap.close();
            }
            if (sourceUrl) {
                URL.revokeObjectURL(sourceUrl);
            }
            if (image) {
                image.src = "";
            }
        }
    }
};
