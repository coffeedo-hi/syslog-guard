package main

import (
	"bytes"
	"encoding/binary"
	"flag"
	"fmt"
	"image"
	"image/color"
	"image/png"
	"math"
	"os"
	"path/filepath"
)

type vec2 struct {
	x, y float64
}

func clamp01(v float64) float64 {
	if v < 0 {
		return 0
	}
	if v > 1 {
		return 1
	}
	return v
}

func lerp(a, b, t float64) float64 {
	return a + (b-a)*t
}

func lerpColor(a, b color.NRGBA, t float64) color.NRGBA {
	t = clamp01(t)
	return color.NRGBA{
		R: uint8(math.Round(lerp(float64(a.R), float64(b.R), t))),
		G: uint8(math.Round(lerp(float64(a.G), float64(b.G), t))),
		B: uint8(math.Round(lerp(float64(a.B), float64(b.B), t))),
		A: uint8(math.Round(lerp(float64(a.A), float64(b.A), t))),
	}
}

func smoothstep(edge0, edge1, x float64) float64 {
	t := clamp01((x - edge0) / (edge1 - edge0))
	return t * t * (3 - 2*t)
}

func blendOver(dst, src color.NRGBA) color.NRGBA {
	sa := float64(src.A) / 255.0
	da := float64(dst.A) / 255.0
	outA := sa + da*(1-sa)
	if outA <= 1e-6 {
		return color.NRGBA{}
	}
	r := (float64(src.R)*sa + float64(dst.R)*da*(1-sa)) / outA
	g := (float64(src.G)*sa + float64(dst.G)*da*(1-sa)) / outA
	b := (float64(src.B)*sa + float64(dst.B)*da*(1-sa)) / outA
	return color.NRGBA{
		R: uint8(math.Round(r)),
		G: uint8(math.Round(g)),
		B: uint8(math.Round(b)),
		A: uint8(math.Round(outA * 255.0)),
	}
}

func distToSegment(p, a, b vec2) float64 {
	abx := b.x - a.x
	aby := b.y - a.y
	apx := p.x - a.x
	apy := p.y - a.y
	denom := abx*abx + aby*aby
	if denom == 0 {
		return math.Hypot(apx, apy)
	}
	t := clamp01((apx*abx + apy*aby) / denom)
	cx := a.x + abx*t
	cy := a.y + aby*t
	return math.Hypot(p.x-cx, p.y-cy)
}

func sdRoundedSegment(p, a, b vec2, r float64) float64 {
	return distToSegment(p, a, b) - r
}

// sdPolygon computes the signed distance to a simple closed polygon (negative inside).
func sdPolygon(p vec2, verts []vec2) float64 {
	n := len(verts)
	d := math.MaxFloat64
	inside := false
	for i, j := 0, n-1; i < n; j, i = i, i+1 {
		vi := verts[i]
		vj := verts[j]
		segD := distToSegment(p, vi, vj)
		if segD < d {
			d = segD
		}
		if ((vi.y > p.y) != (vj.y > p.y)) &&
			(p.x < (vj.x-vi.x)*(p.y-vi.y)/(vj.y-vi.y)+vi.x) {
			inside = !inside
		}
	}
	if inside {
		return -d
	}
	return d
}

// shieldPolygon returns a crisp symmetric enterprise shield polygon in normalized [0,1] space.
func shieldPolygon(scale float64) []vec2 {
	cx, cy := 0.50, 0.49
	base := []vec2{
		{0.50, 0.06},
		{0.69, 0.12},
		{0.87, 0.16},
		{0.87, 0.42},
		{0.84, 0.58},
		{0.77, 0.72},
		{0.65, 0.84},
		{0.50, 0.94},
		{0.35, 0.84},
		{0.23, 0.72},
		{0.16, 0.58},
		{0.13, 0.42},
		{0.13, 0.16},
		{0.31, 0.12},
	}
	out := make([]vec2, len(base))
	for i, v := range base {
		out[i] = vec2{
			x: cx + (v.x-cx)*scale,
			y: cy + (v.y-cy)*scale,
		}
	}
	return out
}

func renderIcon(size int) *image.NRGBA {
	img := image.NewNRGBA(image.Rect(0, 0, size, size))

	outerShield := shieldPolygon(1.00)
	innerShield := shieldPolygon(0.84)

	// Scale stroke widths slightly up on small icons so features stay razor crisp at 16x16.
	aa := 1.15 / float64(size)
	smallBoost := 0.0
	if size <= 16 {
		smallBoost = 0.022
	} else if size <= 32 {
		smallBoost = 0.010
	}

	// Horizontal log/radar bars inside upper-middle shield.
	barR := 0.036 + smallBoost*0.45
	bar1A, bar1B := vec2{0.30, 0.34}, vec2{0.70, 0.34}
	bar2A, bar2B := vec2{0.30, 0.48}, vec2{0.62, 0.48}
	bar3A, bar3B := vec2{0.30, 0.62}, vec2{0.50, 0.62}

	// Pulse / checkmark accent on lower right for instant security recognition.
	chkA := vec2{0.46, 0.63}
	chkB := vec2{0.56, 0.73}
	chkC := vec2{0.74, 0.51}
	chkR := 0.044 + smallBoost*0.55

	// Supersampling grid (4x4 for <=48px, 2x2 for 256px for speed & smoothness).
	samples := 4
	if size >= 128 {
		samples = 2
	}
	invSamples := 1.0 / float64(samples)
	invTotal := 1.0 / float64(samples*samples)

	navyTop := color.NRGBA{R: 15, G: 41, B: 66, A: 255}      // #0F2942
	navyBot := color.NRGBA{R: 11, G: 29, B: 48, A: 255}      // #0B1D30
	innerTop := color.NRGBA{R: 22, G: 66, B: 91, A: 255}     // #16425B
	innerBot := color.NRGBA{R: 13, G: 36, B: 56, A: 255}     // #0D2438
	rimTop := color.NRGBA{R: 56, G: 189, B: 248, A: 255}     // #38BDF8
	rimBot := color.NRGBA{R: 46, G: 196, B: 182, A: 255}     // #2EC4B6
	barCyan := color.NRGBA{R: 56, G: 189, B: 248, A: 245}    // #38BDF8
	barTeal := color.NRGBA{R: 46, G: 196, B: 182, A: 245}    // #2EC4B6
	barSoft := color.NRGBA{R: 125, G: 211, B: 252, A: 235}   // #7DD3FC
	accentMint := color.NRGBA{R: 52, G: 211, B: 153, A: 255} // #34D399
	accentCore := color.NRGBA{R: 236, G: 253, B: 245, A: 255}
	shadowCol := color.NRGBA{R: 4, G: 12, B: 22, A: 120}

	for y := 0; y < size; y++ {
		for x := 0; x < size; x++ {
			var accR, accG, accB, accA float64
			for sy := 0; sy < samples; sy++ {
				for sx := 0; sx < samples; sx++ {
					px := (float64(x) + (float64(sx)+0.5)*invSamples) / float64(size)
					py := (float64(y) + (float64(sy)+0.5)*invSamples) / float64(size)
					p := vec2{px, py}

					col := color.NRGBA{}

					// Subtle drop shadow beneath shield.
					sdShadow := sdPolygon(vec2{px, py - 0.025}, outerShield)
					if sdShadow < 0.04 {
						a := 1.0 - smoothstep(-0.01, 0.04, sdShadow)
						sh := shadowCol
						sh.A = uint8(float64(shadowCol.A) * a)
						col = blendOver(col, sh)
					}

					// Outer shield fill (rounded corners via negative bias).
					sdOut := sdPolygon(p, outerShield) - 0.018
					outCov := 1.0 - smoothstep(-aa, aa, sdOut)
					if outCov > 0 {
						baseCol := lerpColor(navyTop, navyBot, py)
						// Crisp glowing teal-to-cyan border rim.
						rimCol := lerpColor(rimTop, rimBot, clamp01((py-0.08)/0.82))
						sdIn := sdPolygon(p, innerShield) - 0.014
						rimMask := smoothstep(-aa, aa, sdIn)
						shieldCol := lerpColor(baseCol, rimCol, rimMask*0.92)

						// Inner shield subtle radial highlight.
						if sdIn < 0 {
							inGrad := lerpColor(innerTop, innerBot, clamp01((py-0.12)/0.75))
							glow := math.Exp(-((px-0.50)*(px-0.50)+(py-0.30)*(py-0.30))/0.09) * 0.28
							inGrad = lerpColor(inGrad, rimTop, glow)
							shieldCol = lerpColor(inGrad, shieldCol, smoothstep(-0.015, aa, sdIn))
						}

						// Subtle center vertical sheen separator at the top rim.
						if px < 0.50 && sdOut > -0.04 && sdIn >= -0.005 {
							shieldCol = lerpColor(shieldCol, color.NRGBA{R: 224, G: 242, B: 254, A: 255}, 0.16)
						}

						// Radar/log bars inside the shield (clipped smoothly to inner shield).
						if sdIn < 0.008 {
							d1 := sdRoundedSegment(p, bar1A, bar1B, barR)
							d2 := sdRoundedSegment(p, bar2A, bar2B, barR)
							d3 := sdRoundedSegment(p, bar3A, bar3B, barR)

							// Soft teal halo behind log bars.
							halo := math.Max(
								1.0-smoothstep(0, 0.055, d1),
								math.Max(1.0-smoothstep(0, 0.055, d2), 1.0-smoothstep(0, 0.055, d3)),
							)
							if halo > 0 {
								hCol := color.NRGBA{R: 46, G: 196, B: 182, A: uint8(math.Round(halo * 75))}
								shieldCol = blendOver(shieldCol, hCol)
							}

							if c1 := 1.0 - smoothstep(-aa, aa, d1); c1 > 0 {
								bc := barSoft
								bc.A = uint8(math.Round(float64(bc.A) * c1))
								shieldCol = blendOver(shieldCol, bc)
							}
							if c2 := 1.0 - smoothstep(-aa, aa, d2); c2 > 0 {
								bc := barCyan
								bc.A = uint8(math.Round(float64(bc.A) * c2))
								shieldCol = blendOver(shieldCol, bc)
							}
							if c3 := 1.0 - smoothstep(-aa, aa, d3); c3 > 0 {
								bc := barTeal
								bc.A = uint8(math.Round(float64(bc.A) * c3))
								shieldCol = blendOver(shieldCol, bc)
							}
						}

						// Checkmark/pulse badge accent in lower right for strong contrast.
						dChk := math.Min(
							sdRoundedSegment(p, chkA, chkB, chkR),
							sdRoundedSegment(p, chkB, chkC, chkR),
						)
						// Dark cutout halo around checkmark so it pops off the log bars.
						cutCov := 1.0 - smoothstep(-aa, aa, dChk-0.026)
						if cutCov > 0 {
							cut := navyBot
							cut.A = uint8(math.Round(cutCov * 215))
							shieldCol = blendOver(shieldCol, cut)
						}
						// Emerald checkmark body.
						chkCov := 1.0 - smoothstep(-aa, aa, dChk)
						if chkCov > 0 {
							cc := accentMint
							cc.A = uint8(math.Round(chkCov * 255))
							shieldCol = blendOver(shieldCol, cc)
						}
						// Bright inner highlight core for crispness.
						dCore := math.Min(
							sdRoundedSegment(p, chkA, chkB, chkR*0.42),
							sdRoundedSegment(p, chkB, chkC, chkR*0.42),
						)
						coreCov := 1.0 - smoothstep(-aa, aa, dCore)
						if coreCov > 0 {
							cc := accentCore
							cc.A = uint8(math.Round(coreCov * 200))
							shieldCol = blendOver(shieldCol, cc)
						}

						shieldCol.A = uint8(math.Round(float64(shieldCol.A) * outCov))
						col = blendOver(col, shieldCol)
					}

					a := float64(col.A) / 255.0
					accR += float64(col.R) * a
					accG += float64(col.G) * a
					accB += float64(col.B) * a
					accA += a
				}
			}

			meanA := accA * invTotal
			if meanA > 1e-6 {
				img.SetNRGBA(x, y, color.NRGBA{
					R: uint8(math.Round(clamp01((accR*invTotal)/meanA/255.0) * 255.0)),
					G: uint8(math.Round(clamp01((accG*invTotal)/meanA/255.0) * 255.0)),
					B: uint8(math.Round(clamp01((accB*invTotal)/meanA/255.0) * 255.0)),
					A: uint8(math.Round(clamp01(meanA) * 255.0)),
				})
			}
		}
	}

	return img
}

type icoDirEntry struct {
	Width        byte
	Height       byte
	ColorCount   byte
	Reserved     byte
	Planes       uint16
	BitCount     uint16
	BytesInRes   uint32
	ImageOffset  uint32
}

func writeICO(outPath string, sizes []int) error {
	pngFrames := make([][]byte, len(sizes))
	for i, sz := range sizes {
		img := renderIcon(sz)
		var buf bytes.Buffer
		enc := png.Encoder{CompressionLevel: png.BestCompression}
		if err := enc.Encode(&buf, img); err != nil {
			return fmt.Errorf("encode %dx%d PNG: %w", sz, sz, err)
		}
		pngFrames[i] = buf.Bytes()
	}

	var ico bytes.Buffer
	// ICONDIR header: reserved (0), type (1 = ICO), count.
	_ = binary.Write(&ico, binary.LittleEndian, uint16(0))
	_ = binary.Write(&ico, binary.LittleEndian, uint16(1))
	_ = binary.Write(&ico, binary.LittleEndian, uint16(len(sizes)))

	offset := uint32(6 + 16*len(sizes))
	for i, sz := range sizes {
		w := byte(sz)
		h := byte(sz)
		if sz >= 256 {
			w = 0
			h = 0
		}
		entry := icoDirEntry{
			Width:       w,
			Height:      h,
			ColorCount:  0,
			Reserved:    0,
			Planes:      1,
			BitCount:    32,
			BytesInRes:  uint32(len(pngFrames[i])),
			ImageOffset: offset,
		}
		if err := binary.Write(&ico, binary.LittleEndian, entry); err != nil {
			return fmt.Errorf("write ICONDIRENTRY: %w", err)
		}
		offset += uint32(len(pngFrames[i]))
	}

	for _, frame := range pngFrames {
		ico.Write(frame)
	}

	if dir := filepath.Dir(outPath); dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return fmt.Errorf("create output directory %q: %w", dir, err)
		}
	}
	if err := os.WriteFile(outPath, ico.Bytes(), 0o644); err != nil {
		return fmt.Errorf("write %q: %w", outPath, err)
	}
	return nil
}

func main() {
	outPath := flag.String("out", "assets/icon.ico", "output .ico file path")
	flag.Parse()

	sizes := []int{16, 32, 48, 256}
	if err := writeICO(*outPath, sizes); err != nil {
		fmt.Fprintf(os.Stderr, "genicon failed: %v\n", err)
		os.Exit(1)
	}
	info, err := os.Stat(*outPath)
	if err == nil {
		fmt.Printf("Generated %s (%d bytes, frames: 16/32/48/256)\n", *outPath, info.Size())
	} else {
		fmt.Printf("Generated %s\n", *outPath)
	}
}
