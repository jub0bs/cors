package origins

var _ [absentPort][-absentPort]struct{} // => absentPort == 0

var _ [arbitraryPort - 1<<16][-arbitraryPort + 1<<16]struct{} // => arbitraryPort == 1 << 16
