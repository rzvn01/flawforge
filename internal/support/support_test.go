package support

import (
	"net/url"
	"os"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestSystems(t *testing.T) {
	for text, want := range map[string]string{
		"Microsoft Windows 10 Pro 10.0.19045.5608": "Windows 10 2025-10-14", "Microsoft Windows 10 Enterprise LTSC 2019 10.0.17763.1": "Windows 10 Enterprise LTSC 2019 2029-01-09", "Microsoft Windows 10 Enterprise LTSC 10.0.17763.1": "Windows 10 Enterprise LTSC 2019 2029-01-09",
		"Microsoft Windows 10 Enterprise 2016 LTSB 10.0.14393.1": "Windows 10 2016 LTSB 2026-10-13", "Microsoft Windows 10 Enterprise LTSC 2021 10.0.19044.1": "Windows 10 Enterprise LTSC 2021 2027-01-12", "Microsoft Windows 10 IoT Enterprise LTSC 2021 10.0.19044.1": "Windows 10 IoT Enterprise LTSC 2021 2032-01-13",
		"Microsoft Windows 10 IoT Enterprise 10.0.19044.1": "Windows 10 depends", "Windows 10": "Windows 10 depends", "Microsoft Windows 10 Enterprise LTSC": "Windows 10 depends", "Windows 100": "",
		"Microsoft Windows 11 Enterprise 10.0.22631.4890": "Windows 11 23H2 Enterprise and Education 2026-11-10", "Microsoft Windows 11 Pro 10.0.22631.1": "Windows 11 23H2 Home and Pro 2025-11-11", "Microsoft Windows 11 Pro 10.0.29999.1": "", "Microsoft Windows 11 Pro": "",
		"Microsoft Windows 11 Enterprise LTSC 2024 10.0.26100.1": "Windows 11 Enterprise LTSC 2024 2029-10-09",
		"Microsoft Windows 8.1 Pro 6.3.9600":                     "Windows 8.1 2023-01-10", "Microsoft Windows 7 Professional 6.1.7601": "Windows 7 2020-01-14", "Windows Embedded Standard 7": "Windows Embedded Standard 7 2020-10-13", "Windows Embedded Compact 7": "",
		"Microsoft Windows Server 2012 R2 Standard": "Windows Server 2012 R2 2023-10-10", "Microsoft Windows Server 2012 Standard": "Windows Server 2012 2023-10-10", "Microsoft Windows Server 2016 Standard 10.0.14393.1": "Windows Server 2016 2027-01-12", "Windows Server 20160": "", "Microsoft Windows Server 2003 Standard": "Windows Server 2003 2015-07-14", "Microsoft Windows Server 2003 R2 Standard": "Windows Server 2003 R2 2015-07-14",
		"Microsoft Windows 10 Pro Microsoft Windows 11 Pro 10.0.22631": "", // a guess
		"CentOS Linux 7 (Core)": "CentOS 7 2024-06-30", "Centos 7.9.2009": "CentOS 7 2024-06-30", "CentOS Stream 8": "CentOS Stream 8 2024-05-31", "CentOS Linux 70": "", "CentOS release 6.10 (Final)": "CentOS 6 2020-11-30", "Red Hat Enterprise Linux Server release 6.10": "", "Red Hat Enterprise Linux 6.10": "Red Hat Enterprise Linux 6 2020-11-30",
		"Debian GNU/Linux 10 (buster)": "Debian 10 2024-06-30", "Debian 12.8": "Debian 12 2028-06-30", "Debian GNU/Linux trixie/sid": "",
		"Red Hat Enterprise Linux Server 7.9 (Maipo)": "Red Hat Enterprise Linux 7 2024-06-30", "Red Hat Enterprise Linux 8.10 (Ootpa)": "Red Hat Enterprise Linux 8 2029-05-31",
		"Ubuntu 20.04.6 LTS": "Ubuntu 20.04 2025-05-31", "Ubuntu 22.04": "Ubuntu 22.04 2027-05-31", "Ubuntu 23.10": "", "Linux Kernel 4.15.0-20-generic on Ubuntu 18.04 (bionic)": "Ubuntu 18.04 2023-05-31",
		"Amazon Linux 2": "Amazon Linux 2 2026-06-30", "Amazon Linux 2023": "", "Alpine 3.17.2": "Alpine 3.17 2024-11-22", "Alpine Linux v3.2": "", "SUSE Linux Enterprise Server 15 SP4": "SUSE Linux Enterprise Server 15 SP4 2023-12-31", "Suse linux enterprise server 15.4": "SUSE Linux Enterprise Server 15.4 2023-12-31",
		"Microsoft Windows Vista Business 6.0.6002": "Windows Vista 2017-04-11", "Windows XP Embedded": "Windows XP Embedded 2016-01-12", "Microsoft Windows XP Professional": "Windows XP 2014-04-08",
		"Windows Embedded POSReady 2009": "Windows Embedded POSReady 2009 2019-04-09", "Microsoft Windows Embedded POSReady 7 6.1.7601": "Windows Embedded POSReady 7 2021-10-12",
		"Microsoft Windows Embedded 8 Standard 6.2.9200": "Windows Embedded 8 Standard 2023-07-11", "Windows Embedded 8 Industry Pro": "Windows Embedded 8 Industry 2016-01-12", "Windows Embedded 8.1 Industry Pro 6.3.9600": "Windows Embedded 8.1 Industry 2023-07-11",
		"Debian GNU/Linux 7 (wheezy)": "Debian 7 2018-05-31", "Rocky Linux 8.10 (Green Obsidian)": "Rocky Linux 8 2029-05-31", "Rocky Linux 9.6 (Blue Onyx)": "Rocky Linux 9 2032-05-31", "Rocky Linux 80": "",
		"AlmaLinux 8.10 (Cerulean Leopard)": "AlmaLinux 8 2029-05-31", "": "", "Unknown": "", "macOS 12.6": "",
	} {
		got := ""
		if p := System(text); p != nil {
			if got = p.Name + " " + p.Ends; p.Depends != "" {
				got = p.Name + " depends"
			}
		}
		if got != want {
			t.Errorf("%q: %q, expected %q", text, got, want)
		}
	}
}

func TestPrograms(t *testing.T) {
	for _, c := range []struct{ name, versions, want string }{
		{"PostgreSQL 13", "13.4-1", "PostgreSQL 13"}, {"PostgreSQL 13 (x64)", "13.4", "PostgreSQL 13"}, {"PostgreSQL 13", "", ""}, {"PostgreSQL ODBC 13", "13.0", ""},
		{"MySQL Server 5.7", "5.7.30", "MySQL 5.7"}, {"MySQL Workbench 8.0 CE", "8.0.30", ""}, {"MySQL Connector/ODBC 8.0", "8.0.1", ""}, {"MariaDB 10.1 (x64)", "10.1.2.0", "MariaDB 10.1"}, {"MariaDB 10.11 (x64)", "10.11.2.0", "MariaDB 10.11"},
		{"Node.js", "16.20.0", "Node.js 16"}, {"Node.js", "16.20.0,16.3.1", "Node.js 16"}, {"Node.js", "16.20.0,24.1.0", ""}, {"Node.js", "160.1", ""}, {"Node.js tools", "16.1.0", ""},
		{"Python 3.8.10 (64-bit)", "3.8.10150.0", "Python 3.8"}, {"Python 3.10.1 Core Interpreter (64-bit)", "3.10.1150.0", "Python 3.10"}, {"Python 3.1 numpy", "1.2", ""}, {"Python Launcher", "3.8.1", ""},
		{"Microsoft .NET Runtime - 6.0.36 (x64)", "48.1", ".NET 6.0"}, {"Microsoft ASP.NET Core 6.0.36 - Shared Framework (x64)", "6.0.36", ".NET 6.0"}, {"Microsoft Windows Desktop Runtime - 8.0.1 (x64)", "8.0.1", ".NET 8.0"}, {"Microsoft .NET Framework 4.8", "4.8", ""},
		{"OpenSSL 1.1.1w Light (64-bit)", "", "OpenSSL 1.1.1"}, {"OpenSSL 3.0.15 (64-bit)", "", "OpenSSL 3.0"}, {"OpenSSL 1.1.10 (64-bit)", "", ""},
		{"Microsoft SQL Server 2014 (64-bit)", "", "SQL Server 2014"}, {"Microsoft SQL Server 2012 Native Client", "11.4", ""}, {"SQL Server 2016 Database Engine Services", "", "SQL Server 2016"}, {"Microsoft SQL Server 2014 Management Studio", "", ""},
		{"Microsoft Exchange Server 2016 Cumulative Update 23", "15.1", "Exchange Server 2016"}, {"Apache Tomcat 8.5 Tomcat8 (remove only)", "8.5.30", "Apache Tomcat 8.5"}, {"openssl", "1.1.1", ""}, {"python3", "3.6.8", ""},
	} {
		var versions []string
		if c.versions != "" {
			versions = strings.Split(c.versions, ",")
		}
		got := ""
		if p := Program(c.name, versions); p != nil {
			got = p.Name
		}
		if got != c.want {
			t.Errorf("%s %s: %q, expected %q", c.name, c.versions, got, c.want)
		}
	}
}

// Every date has a page and a day on which somebody read it. When that is more than a year ago, this says so; with
// SUPPORT_DATES=strict, as before a release, it fails.
func TestDatesAreRead(t *testing.T) {
	systems, depends, programs := Entries()
	old := map[string]bool{}
	for _, e := range slices.Concat(systems, depends, programs) {
		read, err := time.Parse(time.DateOnly, e.Read)
		page, wrong := url.Parse(e.Page)
		if err != nil || wrong != nil || page.Scheme != "https" || (len(e.Ends) == 0) != (e.Depends != "") {
			t.Errorf("%s: %q read on %q", e.Name, e.Page, e.Read)
		}
		for v, day := range e.Ends {
			if _, err := time.Parse(time.DateOnly, day); err != nil || strings.Contains(e.Name, "{v}") != (v != "") {
				t.Errorf("%s: version %q ends on %q", e.Name, v, day)
			}
		}
		for _, text := range []string{e.Match, e.Not, e.Version} {
			if _, err := regexp.Compile(text); err != nil {
				t.Errorf("%s: %v", e.Name, err)
			}
		}
		if time.Since(read) > 366*24*time.Hour {
			old[e.Page] = true
		}
	}
	for page := range old {
		t.Logf("WARNING: read %s again and change dates.json: that was more than a year ago", page)
	}
	if len(old) > 0 && os.Getenv("SUPPORT_DATES") == "strict" {
		t.Errorf("%d pages were read more than a year ago", len(old))
	}
}

// An index is asked for programs by how their names begin, so every name with a date has to begin like that.
func TestStarts(t *testing.T) {
	_, _, programs := Entries()
	for _, e := range programs {
		if len(e.Starts) == 0 {
			t.Error("nobody asks for", e.Name)
		}
	}
	for _, name := range []string{"PostgreSQL 12 (x64)", "MySQL Server 5.7", "MariaDB 10.3 (x64)", "Node.js", "Python 3.7.9 (64-bit)", "Microsoft .NET Runtime - 6.0.14 (x64)", "Microsoft ASP.NET Core 3.1.10 - Shared Framework (x64)", "Microsoft Windows Desktop Runtime - 6.0.14 (x64)",
		"OpenSSL 1.1.1w Light (64-bit)", "OpenSSL 3.0.8 (64-bit)", "Apache Tomcat 8.5 Tomcat8 (remove only)", "Microsoft SQL Server 2014 (64-bit)", "SQL Server 2014 Database Engine Services", "Microsoft Exchange Server 2016 Cumulative Update 23", "Adobe Flash Player 32 NPAPI"} {
		if !Named(name) || !slices.ContainsFunc(Starts(), func(s string) bool { return strings.HasPrefix(name, s) }) {
			t.Errorf("%s: a date %v, and nobody asks for it", name, Named(name))
		}
	}
}
