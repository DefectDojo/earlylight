// Package all registers every detector. Import it for its side effect.
package all

import (
	_ "github.com/DefectDojo/earlylight/detectors/brotli"
	_ "github.com/DefectDojo/earlylight/detectors/emudhra"
	_ "github.com/DefectDojo/earlylight/detectors/java4shell"
	_ "github.com/DefectDojo/earlylight/detectors/nemesiis"
	_ "github.com/DefectDojo/earlylight/detectors/nginxh2"
	_ "github.com/DefectDojo/earlylight/detectors/php2shell"
	_ "github.com/DefectDojo/earlylight/detectors/sshole"
)
