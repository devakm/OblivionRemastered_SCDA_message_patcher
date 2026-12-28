# OblivionRemastered_SCDA_message_patcher

Python script to fix Oblivion CS compiler issue with localized script messages containing a variable

SCDA Message Patcher - Fix truncated format specifier strings in Oblivion ESP files.

Credit for the discovery of how to fix this issue with a hex editor goes to Hexaee in [this Nexus Mods discussion thread](https://forums.nexusmods.com/topic/13515673-oblivion-remaster-cant-get-message-function-to-print-variable-with-g-or-0f/)

Verified to work with [Magic Loader 2](https://www.nexusmods.com/oblivionremastered/mods/1966)

Example ini file provided for Oscuro's_Oblivion_Overhaul.esp

Patches compiled script data (SCDA) fields in Oblivion ESP files to fix
truncated message strings with format specifiers.

Supported format specifiers:

-   `%g`       - Float/int as whole number
-   `%.0f`     - Float with 0 decimal places
-   `%.1f`     - Float with 1 decimal place
-   `%.2f`     - Float with 2 decimal places
-   `%.Nf`     - Float with N decimal places (any digit)

Supports multiple scripts in a single config file.
`
Usage:
    python scda_message_patcher.py config.ini [--dry-run] [--validate] [--no-backup]

Config file format (INI):

    [Settings]
    esp_path = C:\\path\\to\\plugin.esp

    [ScriptEditorID]
    1 = LOC_SC_ScriptEditorID_ReplacementString_01
    2 = LOC_SC_ScriptEditorID_ReplacementString_02

    - [Settings] section: Required. Contains esp_path to the ESP/ESM file.
    - Each additional section name is the exact script Editor ID (EDID) to patch. You can configure as many as you need.
    - Keys (1, 2, 3...) define the order; strings are matched by file offset.
    - Values are the replacement LOC_ strings. These must be the EXACT same length as the full localization name,
      thich means that when you compile in CS you must remove enough letters from the LOC_ name to account for the added 
      format specifier.
    - Comments: Lines starting with # or ; are ignored.
`

## The sentence needs `{Arg01}`, not `%g`

Patching the plugin is only half of the fix. The patched script passes the number, but the sentence in your
Magic Loader JSON file decides where it appears. The remaster does not use `%g` or `%.0f` there, so the player
sees the code itself: "I have %g."

Write `{Arg01}` where the number goes:

| Where | Content |
|---|---|
| Script source in the CS | `Message "LOC_SC_zOOODragonborneScript_Ihavekille %.0f", sShamanDeadCount` |
| Compiled script after the patch | `LOC_SC_zOOODragonborneScript_Ihavekilled0_01`, plus the variable |
| Magic Loader JSON | `I have killed {Arg01}\|obvArgDecimals(0) tribal shamans.` |

The JSON entry, ready to copy:

```json
{
  "Plugin": "YourPlugin.esp",
  "NewStrings": {
    "LOC_SC_zOOODragonborneScript_Ihavekilled0_01": "I have killed {Arg01}|obvArgDecimals(0) tribal shamans."
  }
}
```

- `|obvArgDecimals(n)` directly after the placeholder sets the number of decimals. Use `0` for whole numbers.
- A second variable is `{Arg02}`. The base game does this too: `Chance is {Arg01} and Disease is {Arg02}`.
- It works the same way in `Message` and in `MessageBox`, also when the box has buttons.

If your message shows `%g` or `%.0f` in game, and the compiled script already has the full key, the plugin is fine.
Only the sentence in the JSON file needs the change.
