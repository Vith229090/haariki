#pragma once

#include <cstddef>
#include <string>

namespace RyomenX {

namespace StealthBypass {

// Installs Mach-O symbol rebinding + Objective-C method hooks.
// Safe to call from a dylib constructor and safe to call repeatedly (idempotent).
void InstallEarlyHooks();

// Full stealth initialization (invokes InstallEarlyHooks and activates stealth state).
void Initialize();

std::string GetDeviceIDFV();
std::string RandomizeDeviceIDFV();
bool IsStealthActive();

// Number of C symbols + ObjC methods successfully hooked.
std::size_t GetHookCount();

// Returns true when a path, dylib name, or URL scheme matches a jailbreak / hook signature.
bool IsSuspiciousIdentifier(const std::string& text);

} // namespace StealthBypass

} // namespace RyomenX
