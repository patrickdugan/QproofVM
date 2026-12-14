"""Apply once in a disposable clean copy of the pinned WHIR tree."""
from pathlib import Path
import shutil

here = Path(__file__).resolve().parent
def replace(file, old, new):
    p = Path('src', file+'.rs')
    s = p.read_text()
    assert old in s
    p.write_text(s.replace(old, new, 1))

shutil.copy(here/'device.rs', 'src/device.rs')
replace('lib', 'extern crate alloc;', 'extern crate alloc;\nmod device;')
original = '''pk.shape_canonical
                .multiply_vec_parallel_with_layout_unchecked(layout, &z_short)?'''
replace('protocol', original, '''if std::env::var_os("QPB_CUDA").is_some() {
                let s=&pk.shape_canonical;
                let mul=|m|crate::device::product(m,&z_short);
                let device=(mul(&s.a),mul(&s.b),mul(&s.c));
                if std::env::var_os("QPB_COMPARE").is_some() {
                    assert_eq!(device, '''+original+''');
                }
                device
            } else { '''+original+' }')
replace('profiling','record_profile_phase(self.phase, start.elapsed());',
        'eprintln!("phase={} us={}", self.phase, start.elapsed().as_micros());')
