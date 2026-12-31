package triage

// Why a finding that nobody reports any more is not fixed, or not proven to be. See Change.Why.
const (
	WhyNewVersion  = "new-version"          // the thing is another one now, but nobody shows that this was repaired
	WhyIgnored     = "ignored"              // the scanner was told to leave it out
	WhyStill       = "same-version"         // the package is there in the same version
	WhyFlawed      = "still-flawed"         // the package is there in another version that has the flaw too
	WhyUnclear     = "unclear"              // it is there in another version, and nobody can tell whether that one has the flaw
	WhyUpdated     = "updated"              // the package was updated, and nobody says that this repairs it; too important to leave
	WhyNotAll      = "perhaps-left-out"     // the image is a new one, but nothing shows that the scan looked for all that it did before; too important to leave
	WhyNoPackages  = "no-list-of-all"       // the same, and the last report has no list of all packages that could show a repair
	WhySameBuild   = "same-build"           // an image does not change without another digest
	WhyOlder       = "older-build"          // what does not have it is older than what had it
	WhyShrunk      = "too-much-gone"        // so much is gone at once that the scanner can have left it out
	WhyPlatform    = "other-platform"       // the image for another processor
	WhyNamed       = "names-itself"         // only the file says what was scanned
	WhyOtherBuild  = "other-build"          // it is about another build than the one that had it, and both can be in use
	WhyMachine     = "other-machine"        // another machine answers at this address
	WhyMethod      = "other-settings"       // the scan looked for other things than before
	WhyCheck       = "check-unknown"        // nothing shows that the scanner still has the check that found it
	WhyPort        = "port-closed"          // the service in which it was found did not answer
	WhyRights      = "fewer-rights"         // it could see less than before
	WhyNotLooked   = "not-looked"           // the scan did not finish, did not reach the host, or does not say so
	WhyNoList      = "no-list"              // nobody lists the packages
	WhyNoPackage   = "no-package"           // the finding does not say in which package it is
	WhyNotNoted    = "package-not-noted"    // an earlier version stored it and did not note whether it had a package
	WhyNotAllNoted = "versions-not-noted"   // not all versions with the flaw were noted, so the one that is there can be one
	WhyAway        = "just-missing"         // the earlier version of its program is missing in the list of the host, but not for long enough
	WhySignedIn    = "only-while-signed-in" // its program is missing in the list of its host, which is no proof of a removal. First this was so on Windows only, hence the word
	WhyOtherMain   = "another-main-version" // its program is gone, and another main version is there, below the limit
	WhyPart        = "list-in-part"         // the list of programs of the host may be incomplete
	WhyWazuh5      = "list-of-wazuh-five"   // what is missing in a list of Wazuh 5 proves nothing yet
	WhyNotListed   = "not-listed"           // the package is not in the list, but the list may not have all, or nobody asked for it
	WhyEarlier     = "earlier"              // what was seen is from before the finding was missing
	WhySettings    = "settings"             // the connection reads less than before, or another one
	WhyUnproven    = "unproven"             // nothing shows that anything has changed
	WhyQuiet       = "not-found-again"      // several complete scans over a long time did not find it again
	WhyKernel      = "old-kernel-runs"      // the repaired kernel is installed, and the host still runs the one before
	WhyKernelSeen  = "kernel-not-seen"      // the repaired kernel is installed, and nobody can tell which one runs
	WhyNoAgent     = "agent-gone"           // the agent that was reported with it left its server, and the machine goes on at another one, which never reported it
	WhyBefore      = "before-proof"         // it left before the app asked for a proof
)

// Whys are all of them.
var Whys = []string{WhyNewVersion, WhyIgnored, WhyStill, WhyFlawed, WhyUnclear, WhyUpdated, WhyNotAll, WhyNoPackages, WhySameBuild, WhyOlder, WhyShrunk, WhyPlatform, WhyNamed, WhyOtherBuild, WhyMachine, WhyMethod, WhyCheck, WhyPort, WhyRights, WhyNotLooked, WhyNoList, WhyNoPackage, WhyNotNoted, WhyNotAllNoted, WhyPart, WhyWazuh5, WhyAway, WhySignedIn, WhyOtherMain, WhyNotListed, WhyEarlier, WhySettings, WhyUnproven, WhyKernel, WhyKernelSeen, WhyQuiet, WhyNoAgent}
