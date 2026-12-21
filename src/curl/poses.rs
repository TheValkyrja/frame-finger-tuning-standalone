use crate::filter::{blend, Hand};
pub fn value(c: f32, press: f32, hybrid: bool) -> f32 {
    let c = c.clamp(0., 1.);
    if hybrid {
        0.60 * c + 0.40 * press.clamp(0., 1.)
    } else {
        c
    }
}
pub fn index_hybrid(c: f32, press: f32, bumper: Option<f32>, clicked: bool) -> f32 {
    if clicked {
        return 1.;
    }
    value(c, press, true).max(bumper.map_or(0., |b| 0.8 * b.clamp(0., 1.)))
}

#[test]
fn hybrid_endpoints_and_monotonicity() {
    let step = |i: i32| i as f32 / 100.;
    for i in 0..=100 {
        let t = step(i);
        assert_eq!(index_hybrid(t, 0., Some(t), false), 0.8 * t);
        for j in 0..=100 {
            let b = step(j);
            assert_eq!(index_hybrid(t, b, Some(0.), false), value(t, b, true));
            assert_eq!(index_hybrid(t, b, None, false), value(t, b, true));
            let curl = |t: f32, b: f32, p| index_hybrid(t.max(b), p, Some(b), false);
            for k in 0..=100 {
                let p = step(k);
                let v = curl(t, b, p);
                assert!(v >= value(t.max(b), p, true) && v <= 1.);
                if i < 100 {
                    assert!(curl(step(i + 1), b, p) >= v);
                }
                if j < 100 {
                    assert!(curl(t, step(j + 1), p) >= v);
                }
                if k < 100 {
                    assert!(curl(t, b, step(k + 1)) >= v);
                }
            }
        }
    }
    assert_eq!(index_hybrid(1., 0., Some(1.), false), 0.8);
    assert_eq!(index_hybrid(0., 0., Some(0.), true), 1.);
}

/// Apply only the available capacitive channels. Leave wrist and all button inputs alone.
pub fn pose(out: &mut Hand, open: &Hand, fist: &Hand, values: [Option<f32>; 5]) {
    for (i, c) in values.into_iter().enumerate() {
        let Some(v) = c.filter(|v| (0.0..=1.0).contains(v)) else {
            continue;
        };
        let (start, end) = if i == 0 {
            (2, 6)
        } else {
            (1 + i * 5, 6 + i * 5)
        };
        for j in (start..end).chain(std::iter::once(26 + i)) {
            out[j] = blend(open[j], fist[j], v);
        }
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    use crate::filter::{angle, valid, Bone};
    #[test]
    fn continuous() {
        let a = [Bone {
            pos: [0., 0., 0., 1.],
            q: [1., 0., 0., 0.],
        }; 31];
        let mut b = a;
        b.fill(Bone {
            pos: [0.1, 0., 0., 1.],
            q: [0.70710677, 0., 0., 0.70710677],
        });
        let mut last = -1.;
        for n in 0..=100 {
            let mut h = a;
            let t = value(n as f32 / 100., 1., false);
            pose(&mut h, &a, &b, [None, Some(t), Some(t), None, None]);
            assert!(valid(&h));
            let v = angle(a[8], h[8]);
            assert!(v > last && v - last < 1.2);
            last = v;
            assert_eq!(h[13], h[8]);
            assert_eq!(h[3], a[3]);
            assert_eq!(h[18], a[18]);
            assert_eq!(h[1], a[1]);
            if n == 50 {
                assert!((v - 45.).abs() < 0.01)
            }
        }
        assert_eq!(value(1., 0., true), 0.6);
        assert_eq!(value(1., 1., true), 1.);
    }
}
