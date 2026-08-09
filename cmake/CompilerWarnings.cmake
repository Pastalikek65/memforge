# Strict, deterministic warning policy for memforge.
# Every translation unit must compile warning-free; -Werror is mandatory
# in CI. Flags are split per compiler family — GCC rejects a few flags
# that Clang understands (and vice versa).

function(setup_project_warnings target visibility)
    if(MSVC)
        target_compile_options(${target} ${visibility} /W4 /WX /permissive-)
        return()
    endif()

    set(common_flags
        -Wall
        -Wextra
        -Wpedantic
        -Wconversion
        -Wsign-conversion
        -Wshadow
        -Wold-style-cast
        -Wcast-qual
        -Wcast-align
        -Wnull-dereference
        -Wdouble-promotion
        -Wformat=2
        -Wundef
        -Wmissing-declarations
        -Wredundant-decls
        -Woverloaded-virtual
        -Wnon-virtual-dtor
        -Wdeprecated
        -Wctor-dtor-privacy
        -Wzero-as-null-pointer-constant
        -Wmissing-field-initializers
        -Wuninitialized
        -Werror)

    if(CMAKE_CXX_COMPILER_ID STREQUAL "GNU")
        list(APPEND common_flags -Wuseless-cast -Wstrict-aliasing=3)
    endif()

    if(CMAKE_CXX_COMPILER_ID STREQUAL "Clang")
        list(APPEND common_flags -Wheader-hygiene)
    endif()

    target_compile_options(${target} ${visibility} ${common_flags})
endfunction()