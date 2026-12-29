"""Regression coverage for review-only PHP template drafts and catalog edits."""

import os
import unittest
from unittest.mock import patch

from libs.app.php_manager.apt_review import AptSeries
from libs.app.php_manager.extension_templates import (
    ExtensionCatalog, ExtensionTemplate, TemplateAvailability, preview_template, update_catalog,
)
from libs.app.php_manager.source_builds import source_build_profiles


class PHPTemplateDraftTests(unittest.TestCase):
    def test_preview_keeps_selection_and_explains_unavailable_candidates(self):
        template = ExtensionTemplate("JBCore", ("apcu", "curl", "imagick"))
        apt = AptSeries("8.2", {"php8.2-curl": "8.2.31"}, {"php8.2-apcu": "5.2"}, frozenset({"php8.2-apcu"}))
        selected = {"curl", "zip"}
        preview = preview_template(template, selected, apt.unavailable)
        self.assertEqual(preview.added, ("apcu",))
        self.assertEqual(preview.selected, ("curl",))
        self.assertEqual(preview.unavailable, (("imagick", TemplateAvailability.NO_REPOSITORY_CANDIDATE),))
        self.assertEqual(selected, {"curl", "zip"})

        build = next(profile for profile in source_build_profiles() if profile.version == "8.6.1")
        template = ExtensionTemplate("JBCore", (*template.extensions, "pspell"))
        preview = preview_template(template, selected, build.unavailable)
        self.assertEqual(preview.added, ("apcu", "imagick"))
        self.assertEqual(preview.selected, ("curl",))
        self.assertEqual(preview.unavailable, (("pspell", TemplateAvailability.NOT_IN_BUILD_PROFILE),))

    def test_rename_replaces_one_item_and_rejects_collisions(self):
        old = ExtensionTemplate("Old", ("apcu",))
        other = ExtensionTemplate("Other", ("curl",))
        catalog = ExtensionCatalog(5, (old, other))
        named = ExtensionTemplate("JBCore", old.extensions)
        renamed = update_catalog(catalog, named, previous_name=old.name)
        self.assertEqual(renamed, ExtensionCatalog(6, (named, other)))
        with self.assertRaises(ValueError):
            update_catalog(catalog, other, previous_name=old.name)
        with self.assertRaises(ValueError):
            update_catalog(catalog, old, create_only=True)
        with self.assertRaises(ValueError):
            update_catalog(renamed, named, previous_name=old.name)
        self.assertEqual(update_catalog(renamed, named, previous_name=named.name), renamed)

    @unittest.skipIf(os.name == "nt", "c_menu is POSIX-only")
    def test_load_template_shows_review_before_adding_to_package_draft(self):
        from libs.app.menus.app_45_php_manager import menu as php_menu, template_menu

        packages = php_menu._PackagesMenu(lambda: None)
        packages.snapshot = AptSeries("8.2", {}, {"php8.2-apcu": "5.2"}, frozenset({"php8.2-apcu"}))
        packages.selected = {"php8.2-curl", "php8.2-zip"}
        row = ExtensionTemplate("JBCore", ("apcu", "curl", "imagick"))
        with patch.object(php_menu, "load_catalog", return_value=ExtensionCatalog(2, (row,))), \
                patch.object(php_menu, "choose_template", return_value=row), \
                patch.object(php_menu, "read_apt_series", return_value=packages.snapshot), \
                patch.object(template_menu, "confirm", return_value=False) as confirm:
            packages._load_extension_template(None)
            self.assertEqual(packages.selected, {"php8.2-curl", "php8.2-zip"})
            prompt = confirm.call_args.args[0]
            self.assertIn("apcu", prompt)
            self.assertIn("curl", prompt)
            self.assertIn("imagick", prompt)
            confirm.return_value = True
            packages._load_extension_template(None)
            self.assertEqual(packages.selected, {"php8.2-apcu", "php8.2-curl", "php8.2-zip"})
