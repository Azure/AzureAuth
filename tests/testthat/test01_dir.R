context("AzureR directory")

test_that("AzureR_dir constructs a clean path without empty path components",
{
    old_az <- Sys.getenv("R_AZURE_DATA_DIR", unset=NA)
    old_user <- Sys.getenv("R_USER_DATA_DIR", unset=NA)
    on.exit({
        if(is.na(old_az)) Sys.unsetenv("R_AZURE_DATA_DIR") else Sys.setenv(R_AZURE_DATA_DIR=old_az)
        if(is.na(old_user)) Sys.unsetenv("R_USER_DATA_DIR") else Sys.setenv(R_USER_DATA_DIR=old_user)
    }, add=TRUE)

    Sys.unsetenv("R_AZURE_DATA_DIR")
    Sys.unsetenv("R_USER_DATA_DIR")

    default_dir <- AzureR_dir()
    expect_false(grepl("//", default_dir, fixed=TRUE))
    expect_identical(basename(default_dir), "AzureR")
    if(.Platform$OS.type == "windows")
        expect_false(grepl("/", default_dir, fixed=TRUE))

    tmp_base <- tempfile("az_data_")
    dir.create(tmp_base)
    on.exit(unlink(tmp_base, recursive=TRUE), add=TRUE)

    Sys.setenv(R_USER_DATA_DIR=tmp_base)
    custom_dir <- AzureR_dir()
    expect_false(grepl("//", custom_dir, fixed=TRUE))
    if(.Platform$OS.type == "windows")
        expect_false(grepl("/", custom_dir, fixed=TRUE))

    expect_false(dir.exists(custom_dir))
    expect_true(create_AzureR_dir())
    expect_true(dir.exists(custom_dir))
})
