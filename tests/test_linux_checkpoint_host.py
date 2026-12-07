import copy
import json
import os
import sys
import unittest
from unittest.mock import patch
from secure_release import cef_cache, linux_checkpoint_host as host


class LinuxCheckpointHostTests(unittest.TestCase):
    @unittest.skipUnless(sys.platform == 'linux' and os.environ.get('GITHUB_ACTIONS') == 'true',
                         'Native hosted Linux fingerprint proof')
    def test_native_host_retains_exact_critical_toolchain_fingerprint(self):
        observed = host.fingerprint()
        print('LINUX_CHECKPOINT_NATIVE_HOST ' + json.dumps(observed, sort_keys=True))
        self.assertEqual(observed, host.HOST)

    def test_each_critical_host_field_remains_mandatory_for_current_images(self):
        record = cef_cache.LINUX_RELEASE_CONTINUATION
        artifact, digest = record['artifacts']['cef-checkpoint']
        selected = dict(run=record['run'], attempt=1, artifact_id=artifact, artifact_sha256=digest)
        original = {'image': host.IMAGES[0], 'recipe': 'exact', 'platform_inputs': {'sha256': 'exact'}}
        for image in ('20261025.353.1', '20261026.354.1'):
            self.assertIn(image, host.IMAGES)
            expected = dict(original, image=image)
            for field in host.HOST:
                altered = dict(host.HOST, **{field: 'changed'})
                with self.subTest(image=image, field=field), \
                     patch.dict('os.environ', GITHUB_SHA='a'*40, ImageVersion=image), \
                     patch.object(host, 'fingerprint', return_value=altered), \
                     self.assertRaises(ValueError):
                    host.prepare(selected, expected, original, {})

    def test_reviewed_migration_retains_all_other_identity_fields(self):
        record = cef_cache.LINUX_RELEASE_CONTINUATION
        artifact, digest = record['artifacts']['cef-checkpoint']
        selected = dict(run=record['run'], attempt=1, artifact_id=artifact, artifact_sha256=digest)
        original = {'image': host.IMAGES[0], 'recipe': 'exact', 'platform_inputs': {'sha256': 'exact'}}
        expected = dict(original, image=host.IMAGES[1])
        with patch.dict('os.environ', GITHUB_SHA='a'*40, ImageVersion=host.IMAGES[1]), patch.object(host, 'fingerprint', return_value=host.HOST):
            environment = {}
            result = host.prepare(selected, expected, original, environment)
            self.assertEqual(environment['ImageVersion'], host.IMAGES[0])
            self.assertEqual(result['runner_image_actual'], host.IMAGES[1])
            for field in ('recipe', 'platform_inputs'):
                altered = copy.deepcopy(expected)
                altered[field] = 'different'
                with self.assertRaises(ValueError):
                    host.prepare(selected, altered, original, {})
            with patch.object(host, 'fingerprint', return_value=dict(host.HOST, gcc14='15.0.0')):
                with self.assertRaises(ValueError):
                    host.prepare(selected, expected, original, {})
            with self.assertRaises(ValueError):
                host.prepare(dict(selected, artifact_sha256='0'*64), expected, original, {})
            for image in host.IMAGES[2:]:
                with self.subTest(image=image), patch.dict('os.environ', ImageVersion=image):
                    result = host.prepare(selected, dict(expected, image=image), original, {})
                    self.assertEqual(result['runner_image_actual'], image)
                    # New image admission must never waive content identity.
                    with patch.object(host, 'fingerprint', return_value=dict(host.HOST, ninja='99.0.0')):
                        with self.assertRaises(ValueError):
                            host.prepare(selected, dict(expected, image=image), original, {})
            with patch.dict('os.environ', ImageVersion='20990101.1.1'):
                with self.assertRaises(ValueError):
                    host.prepare(selected, dict(expected, image='20990101.1.1'), original, {})

    def test_070_engine_checkpoint_binds_exact_producer_and_artifact(self):
        record = cef_cache.RELEASE_070_LINUX_ENGINE_CHECKPOINT
        selected = dict(run=record['run'], attempt=record['attempt'],
                        artifact_id=record['artifact_id'], artifact_sha256=record['artifact_sha256'])
        self.assertEqual(cef_cache.selected_revision(selected, 'linux', 'cef-checkpoint', 'a'*40),
                         record['revision'])
        for field, value in (('artifact_id', 1), ('artifact_sha256', '0'*64), ('attempt', 2)):
            with self.subTest(field=field), self.assertRaises(ValueError):
                cef_cache.selected_revision(dict(selected, **{field: value}),
                                            'linux', 'cef-checkpoint', 'a'*40)
        with self.assertRaises(ValueError):
            cef_cache.selected_revision(selected, 'linux', 'vcpkg-binaries', 'a'*40)
        with self.assertRaises(ValueError):
            cef_cache.selected_revision(selected, 'windows', 'cef-checkpoint', 'a'*40)

    def test_071_engine_checkpoint_binds_exact_producer_and_artifact(self):
        record = cef_cache.RELEASE_071_LINUX_ENGINE_CHECKPOINT
        selected = dict(run=record['run'], attempt=record['attempt'],
                        artifact_id=record['artifact_id'], artifact_sha256=record['artifact_sha256'])
        self.assertEqual(cef_cache.selected_revision(selected, 'linux', 'cef-checkpoint', 'a'*40),
                         record['revision'])
        for field, value in (('artifact_id', 1), ('artifact_sha256', '0'*64), ('attempt', 2)):
            with self.subTest(field=field), self.assertRaises(ValueError):
                cef_cache.selected_revision(dict(selected, **{field: value}),
                                            'linux', 'cef-checkpoint', 'a'*40)
        with self.assertRaises(ValueError):
            cef_cache.selected_revision(selected, 'linux', 'vcpkg-binaries', 'a'*40)
        with self.assertRaises(ValueError):
            cef_cache.selected_revision(selected, 'windows', 'cef-checkpoint', 'a'*40)

    def test_072_engine_checkpoint_binds_exact_producer_and_artifact(self):
        record = cef_cache.RELEASE_072_LINUX_ENGINE_CHECKPOINT
        selected = dict(run=record['run'], attempt=record['attempt'],
                        artifact_id=record['artifact_id'], artifact_sha256=record['artifact_sha256'])
        self.assertEqual(cef_cache.selected_revision(selected, 'linux', 'cef-checkpoint', 'a'*40),
                         record['revision'])
        for field, value in (('artifact_id', 1), ('artifact_sha256', '0'*64), ('attempt', 2)):
            with self.subTest(field=field), self.assertRaises(ValueError):
                cef_cache.selected_revision(dict(selected, **{field: value}),
                                            'linux', 'cef-checkpoint', 'a'*40)
        with self.assertRaises(ValueError):
            cef_cache.selected_revision(selected, 'linux', 'vcpkg-binaries', 'a'*40)
        with self.assertRaises(ValueError):
            cef_cache.selected_revision(selected, 'windows', 'cef-checkpoint', 'a'*40)

    def test_073_engine_checkpoint_binds_exact_producer_and_artifact(self):
        record = cef_cache.RELEASE_073_LINUX_ENGINE_CHECKPOINT
        selected = dict(run=record['run'], attempt=record['attempt'],
                        artifact_id=record['artifact_id'], artifact_sha256=record['artifact_sha256'])
        self.assertEqual(cef_cache.selected_revision(selected, 'linux', 'cef-checkpoint', 'a'*40),
                         record['revision'])
        for field, value in (('artifact_id', 1), ('artifact_sha256', '0'*64), ('attempt', 2)):
            with self.subTest(field=field), self.assertRaises(ValueError):
                cef_cache.selected_revision(dict(selected, **{field: value}),
                                            'linux', 'cef-checkpoint', 'a'*40)
        with self.assertRaises(ValueError):
            cef_cache.selected_revision(selected, 'linux', 'vcpkg-binaries', 'a'*40)
        with self.assertRaises(ValueError):
            cef_cache.selected_revision(selected, 'windows', 'cef-checkpoint', 'a'*40)

    def test_074_engine_checkpoint_binds_exact_producer_and_artifact(self):
        record = cef_cache.RELEASE_074_LINUX_ENGINE_CHECKPOINT
        selected = dict(run=record['run'], attempt=record['attempt'],
                        artifact_id=record['artifact_id'], artifact_sha256=record['artifact_sha256'])
        self.assertEqual(cef_cache.selected_revision(selected, 'linux', 'cef-checkpoint', 'a'*40),
                         record['revision'])
        for field, value in (('artifact_id', 1), ('artifact_sha256', '0'*64), ('attempt', 2)):
            with self.subTest(field=field), self.assertRaises(ValueError):
                cef_cache.selected_revision(dict(selected, **{field: value}),
                                            'linux', 'cef-checkpoint', 'a'*40)
        with self.assertRaises(ValueError):
            cef_cache.selected_revision(selected, 'linux', 'vcpkg-binaries', 'a'*40)
        with self.assertRaises(ValueError):
            cef_cache.selected_revision(selected, 'windows', 'cef-checkpoint', 'a'*40)

    def test_engine_checkpoint_authorised_for_reviewed_image_migration(self):
        image = '20261129.29.1'
        self.assertIn(image, host.IMAGES)
        for record in (cef_cache.RELEASE_070_LINUX_ENGINE_CHECKPOINT,
                       cef_cache.RELEASE_071_LINUX_ENGINE_CHECKPOINT,
                       cef_cache.RELEASE_072_LINUX_ENGINE_CHECKPOINT,
                       cef_cache.RELEASE_073_LINUX_ENGINE_CHECKPOINT,
                       cef_cache.RELEASE_074_LINUX_ENGINE_CHECKPOINT):
            selected = dict(run=record['run'], attempt=record['attempt'],
                            artifact_id=record['artifact_id'], artifact_sha256=record['artifact_sha256'])
            original = {'image': host.IMAGES[0], 'recipe': 'exact', 'platform_inputs': {'sha256': 'exact'}}
            expected = dict(original, image=image)
            with self.subTest(run=record['run']), \
                 patch.dict('os.environ', GITHUB_SHA='a'*40, ImageVersion=image), \
                 patch.object(host, 'fingerprint', return_value=host.HOST):
                environment = {}
                result = host.prepare(selected, expected, original, environment)
                self.assertEqual(environment['ImageVersion'], host.IMAGES[0])
                self.assertEqual(result['runner_image_actual'], image)
                self.assertEqual(result['checkpoint_image_identity'], host.IMAGES[0])
                # The exact reviewed artifact remains mandatory.
                with self.assertRaises(ValueError):
                    host.prepare(dict(selected, artifact_sha256='0'*64), expected, original, {})
                # A different producer run is never authorised by this record.
                with self.assertRaises(ValueError):
                    host.prepare(dict(selected, run=record['run'] + 1), expected, original, {})
                # Content identity is never waived by image admission.
                with patch.object(host, 'fingerprint', return_value=dict(host.HOST, ninja='99.0.0')):
                    with self.assertRaises(ValueError):
                        host.prepare(selected, expected, original, {})
