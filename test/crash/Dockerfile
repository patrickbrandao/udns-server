# Image of the step [crash] of `make check-full`: only test/crash and an empty folder, which gives
# its owner to the volume of the data. Nothing is downloaded, and nothing of it goes to the product,
# whose image is the one of the Dockerfile in the root. scripts/check-crash.sh builds it, from a
# folder that has only these two, and removes it at the end.
FROM scratch
COPY crash /crash
COPY --chown=65534:65534 data /data
