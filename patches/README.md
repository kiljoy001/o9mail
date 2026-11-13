# Toolchain patch: ranged view reads

`mailfs` implements an optional `readTextAt(id, path, offset, count)` controller
method so a 9P client reading `inbox/message` decrypts only the chunk covering
the requested range. The stock Objective-9C view runtime only calls
`readText(id, path)` and then slices the whole returned string.

`o9_view.c` in this directory is the modified runtime source. It tries
`readTextAt` first and falls back to `readText` when the controller returns nil,
so existing apps are unaffected.

Apply it to the Objective-9C tree and rebuild the runtime library:

```rc
cp patches/o9_view.c <objective-9c>/o9_view.c
cd <objective-9c>
mk libo9.a
cp libo9.a <toolchain-directory>/libo9.a
```

Then relink `mailfs` and any other app that should use ranged reads. The
controller side lives in `mailfs.o9`; it is optional and can be omitted without
changing the app's ABI.
