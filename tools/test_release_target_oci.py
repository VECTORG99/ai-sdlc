import hashlib
import json
import unittest
from release_target_oci import verify
class BindingTests(unittest.TestCase):
    def fixture(self,platform='amd64'):
        blobs={}
        def put(value):
            raw=value if isinstance(value,bytes) else json.dumps(value).encode();digest='sha256:'+hashlib.sha256(raw).hexdigest();blobs[digest]=raw;return {'digest':digest,'size':len(raw)}
        config=put({'os':'linux','architecture':platform});layer=put(b'actual synthetic layer bytes')
        manifest=put({'schemaVersion':2,'config':config,'layers':[layer]})
        index=put({'schemaVersion':2,'manifests':[manifest]})
        return blobs,manifest['digest'],index['digest'],put
    def test_exact_manifest_and_single_wrapper_bind_both_directions(self):
        b,m,i,_=self.fixture()
        for reference,runtime in ((m,i),(i,m),(m,m),(i,i)):
            result=verify(reference,runtime,lambda digest,limit:b[digest],arch='amd64');self.assertTrue(result['allContentHashesVerified']);self.assertEqual(result['manifestDigest'],m)
    def test_foreign_platform_multiple_manifests_and_corrupt_content_fail(self):
        b,m,i,put=self.fixture('arm64')
        with self.assertRaises(ValueError):verify(m,i,lambda digest,limit:b[digest],arch='amd64')
        b,m,i,put=self.fixture();wrong=put({'schemaVersion':2,'manifests':[{'digest':m,'size':len(b[m])}]*2})['digest']
        with self.assertRaises(ValueError):verify(m,wrong,lambda digest,limit:b[digest],arch='amd64')
        b,m,i,put=self.fixture();b[m]=b'corrupted'
        with self.assertRaises(ValueError):verify(m,i,lambda digest,limit:b[digest],arch='amd64')

    def test_multiarch_index_resolves_the_host_image_and_rejects_ambiguity(self):
        b,m,i,put=self.fixture()
        # A published two-architecture index: both entries carry a platform.
        arm=put({'os':'linux','architecture':'arm64'})
        arm_layer=put(b'arm64 synthetic layer bytes')
        arm_manifest=put({'schemaVersion':2,'config':arm,'layers':[arm_layer]})
        entries=[{'digest':m,'size':len(b[m]),'platform':{'os':'linux','architecture':'amd64'}},
                 {'digest':arm_manifest['digest'],'size':len(b[arm_manifest['digest']]),'platform':{'os':'linux','architecture':'arm64'}}]
        index=put({'schemaVersion':2,'manifests':entries})['digest']
        read=lambda digest,limit:b[digest]
        amd=verify(index,index,read,arch='amd64');self.assertEqual(amd['manifestDigest'],m)
        arm_result=verify(index,index,read,arch='arm64');self.assertEqual(arm_result['manifestDigest'],arm_manifest['digest'])
        # No entry of the host platform: closed rejection.
        with self.assertRaises(ValueError):verify(index,index,read,arch='riscv64')
        # Two images of the host architecture are not one image.
        entries.append({'digest':m,'size':len(b[m]),'platform':{'os':'linux','architecture':'amd64'}})
        duplicated=put({'schemaVersion':2,'manifests':entries})['digest']
        with self.assertRaises(ValueError):verify(duplicated,duplicated,read,arch='amd64')
        # A single entry whose platform names another architecture never resolves.
        foreign=put({'schemaVersion':2,'manifests':[{'digest':arm_manifest['digest'],'size':len(b[arm_manifest['digest']]),'platform':{'os':'linux','architecture':'arm64'}}]})['digest']
        with self.assertRaises(ValueError):verify(foreign,foreign,read,arch='amd64')
        self.assertEqual(verify(foreign,foreign,read,arch='arm64')['manifestDigest'],arm_manifest['digest'])
