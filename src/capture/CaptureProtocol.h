#pragma once

namespace agp {

enum class CaptureExit { Success = 0, Failed = 1, Permission = 20, DiskFull, Directory, BackendUnavailable };

} // namespace agp
