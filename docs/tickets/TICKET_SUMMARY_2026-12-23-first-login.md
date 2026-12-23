# The first login can change the password

## Description

A new administrator has to change the password at the first login, on the page Account. That page showed `[object HTMLFormElement]` in place of the fields, so nobody could finish the first login of a newly installed SBC in a browser. The fault came with the single sign-on page: Account gives its form in a list within a list, and the function that builds the elements of a page opened only one level.

## Acceptance Criteria

- The page Account shows the fields for the current and the new password, and the other pages open after the change.
- A test fails when a list within a list is not opened.

## Work Implemented

- `internal/gui/assets/ui/dom.js`: `h()` takes lists of any depth. Text still becomes a text node.
- `internal/gui/lib_test.mjs`: the test.

## Testing Needed

- Done: the test fails without the change and passes with it; the page was opened in a real Chrome on the branch of the User's Manual, and shows the three fields.
- Open: the first login on a newly installed SBC, in a browser.
