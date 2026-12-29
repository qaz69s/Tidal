package fec

import "errors"

// Coeffs returns k coefficients for repair symbol j of a block.
// They form a block-seeded randomised Cauchy matrix: x_j = perm[128+j], y_i = perm[i],
// c = 1/(x_j ^ y_i). Every square sub-matrix of a Cauchy matrix is invertible, so any
// k received symbols (sources+repairs) always decode (MDS). Requires k<=128, j<128.
func Coeffs(blockID uint32, j int, k int) []byte {
	perm := blockPerm(blockID)
	return coeffsFromPerm(&perm, j, k)
}

func coeffsFromPerm(perm *[256]byte, j, k int) []byte {
	x := perm[128+j]
	out := make([]byte, k)
	for i := 0; i < k; i++ {
		out[i] = gfInv(x ^ perm[i])
	}
	return out
}

func blockPerm(blockID uint32) [256]byte {
	var p [256]byte
	for i := range p {
		p[i] = byte(i)
	}
	s := uint64(blockID)*0x9E3779B97F4A7C15 + 0x632BE59BD9B4E019
	for i := 255; i > 0; i-- {
		s ^= s >> 12
		s ^= s << 25
		s ^= s >> 27
		v := (s * 2685821657736338717) >> 32
		jj := int(v % uint64(i+1))
		p[i], p[jj] = p[jj], p[i]
	}
	return p
}

// MaxK and MaxR bound block geometry.
const (
	MaxK = 128
	MaxR = 128
)

// Encode produces r repair symbols for the given source symbols.
// Sources are zero padded to the longest source length L.
func Encode(blockID uint32, sources [][]byte, r int) [][]byte {
	k := len(sources)
	L := 0
	for _, s := range sources {
		if len(s) > L {
			L = len(s)
		}
	}
	rep := make([][]byte, r)
	perm := blockPerm(blockID)
	buf := make([]byte, r*L)
	for j := 0; j < r; j++ {
		c := coeffsFromPerm(&perm, j, k)
		out := buf[j*L : (j+1)*L : (j+1)*L]
		for i, s := range sources {
			mulAddSlice(out[:len(s)], s, c[i])
		}
		rep[j] = out
	}
	return rep
}

var ErrNotEnough = errors.New("fec: not enough symbols")

// Decoder collects symbols of one block.
type Decoder struct {
	BlockID uint32
	K       int // 0 = unknown yet
	src     map[int][]byte
	rep     map[int][]byte
	Done    bool
}

func NewDecoder(blockID uint32) *Decoder {
	return &Decoder{BlockID: blockID, src: map[int][]byte{}, rep: map[int][]byte{}}
}

// AddSource returns false if duplicate. The decoder takes ownership of sym (no copy);
// callers must not modify it afterwards.
func (d *Decoder) AddSource(idx int, sym []byte) bool {
	if _, ok := d.src[idx]; ok {
		return false
	}
	d.src[idx] = sym
	return true
}

// AddRepair takes ownership of sym like AddSource.
func (d *Decoder) AddRepair(idx, k int, sym []byte) bool {
	if d.K == 0 {
		d.K = k
	}
	j := idx - k
	if j < 0 {
		return false
	}
	if _, ok := d.rep[j]; ok {
		return false
	}
	d.rep[j] = sym
	return true
}

// Missing lists source indices not yet received (only valid when K known).
func (d *Decoder) Missing() []int {
	var m []int
	for i := 0; i < d.K; i++ {
		if _, ok := d.src[i]; !ok {
			m = append(m, i)
		}
	}
	return m
}

// TryRecover attempts to rebuild missing sources. Returns map idx->symbol (length L, zero padded).
func (d *Decoder) TryRecover() (map[int][]byte, error) {
	if d.Done || d.K == 0 {
		return nil, ErrNotEnough
	}
	miss := d.Missing()
	if len(miss) == 0 {
		d.Done = true
		return nil, nil
	}
	if len(d.rep) < len(miss) {
		return nil, ErrNotEnough
	}
	L := 0
	for _, r := range d.rep {
		if len(r) > L {
			L = len(r)
		}
	}
	m := len(miss)
	// build rows: for each repair, subtract known sources, leaving equations on missing
	type row struct {
		c []byte
		v []byte
	}
	var rows []row
	perm := blockPerm(d.BlockID)
	for j, r := range d.rep {
		c := coeffsFromPerm(&perm, j, d.K)
		v := make([]byte, L)
		copy(v, r)
		for i, s := range d.src {
			if i < d.K {
				n := len(s)
				if n > L {
					n = L
				}
				mulAddSlice(v[:n], s[:n], c[i])
			}
		}
		rc := make([]byte, m)
		for t, i := range miss {
			rc[t] = c[i]
		}
		rows = append(rows, row{rc, v})
	}
	// gaussian elimination
	rank := 0
	for col := 0; col < m && rank < len(rows); col++ {
		p := -1
		for r := rank; r < len(rows); r++ {
			if rows[r].c[col] != 0 {
				p = r
				break
			}
		}
		if p < 0 {
			continue
		}
		rows[rank], rows[p] = rows[p], rows[rank]
		inv := gfInv(rows[rank].c[col])
		mulSlice(rows[rank].c, inv)
		mulSlice(rows[rank].v, inv)
		for r := range rows {
			if r != rank && rows[r].c[col] != 0 {
				f := rows[r].c[col]
				mulAddSlice(rows[r].c, rows[rank].c, f)
				mulAddSlice(rows[r].v, rows[rank].v, f)
			}
		}
		rank++
	}
	if rank < m {
		return nil, ErrNotEnough
	}
	out := make(map[int][]byte, m)
	for t, i := range miss {
		// row t has pivot at col t (no skipped columns since rank==m)
		out[i] = rows[t].v
		d.src[i] = rows[t].v
	}
	d.Done = true
	return out, nil
}
