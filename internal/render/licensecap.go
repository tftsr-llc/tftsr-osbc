// SPDX-License-Identifier: AGPL-3.0-only

package render

// The license bounds the calls the SBC holds at once. Under a paid license a 911 call is never refused for it (owner decision,
// 2026-12-24): it goes over; in the free tier and under a trial or lab license the number is hard. The count is a dialog profile
// every call is in, from its INVITE to its end. The bound of the license at the time of the rendering is part of the configuration; the one
// in force is pushed into $sht(lic=>cap) by the license publisher (osbc-license publish) and takes over. 0 is no bound. As with a trunk's cap,
// the count is read and not reserved, so INVITEs handled at the same instant can exceed it by at most the number of workers.

// licenseProfile is the dialog profile every call is in.
const licenseProfile = "licensed"
