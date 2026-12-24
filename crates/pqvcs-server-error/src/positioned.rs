//! Declarative macro for positioned server refusal errors.

/// Defines a positioned refusal error struct together with its `code()`,
/// [`std::fmt::Display`], and [`std::error::Error`] implementations.
///
/// Supports both offset-based (`kind`, `offset`, `field`) and position-based
/// (`kind`, `field`, `position`) layouts, optional trailing public fields, and
/// an optional `optional_suffix: <field>` clause that appends `" ({suffix})"`
/// when the named `Option<_>` field is `Some`.
///
/// The error kind type must provide a `pub const fn code(self) -> &'static str`
/// method.
#[macro_export]
macro_rules! define_positioned_error {
    (
        $(#[$struct_meta:meta])*
        pub struct $name:ident {
            $(#[$kind_meta:meta])*
            pub kind: $kind_ty:ty,
            $(#[$offset_meta:meta])*
            pub offset: usize,
            $(#[$field_meta:meta])*
            pub field: &'static str,
            $(
                $(#[$extra_meta:meta])*
                pub $extra_name:ident: $extra_ty:ty,
            )*
        }
        format: $fmt:literal,
        $(optional_suffix: $suffix:ident $(,)?)?
    ) => {
        $(#[$struct_meta])*
        pub struct $name {
            $(#[$kind_meta])*
            pub kind: $kind_ty,
            $(#[$offset_meta])*
            pub offset: usize,
            $(#[$field_meta])*
            pub field: &'static str,
            $(
                $(#[$extra_meta])*
                pub $extra_name: $extra_ty,
            )*
        }

        $crate::define_positioned_error!(
            @impls $name, offset, $fmt $(, $suffix)?
        );
    };
    (
        $(#[$struct_meta:meta])*
        pub struct $name:ident {
            $(#[$kind_meta:meta])*
            pub kind: $kind_ty:ty,
            $(#[$field_meta:meta])*
            pub field: &'static str,
            $(#[$pos_meta:meta])*
            pub position: usize,
            $(
                $(#[$extra_meta:meta])*
                pub $extra_name:ident: $extra_ty:ty,
            )*
        }
        format: $fmt:literal,
        $(optional_suffix: $suffix:ident $(,)?)?
    ) => {
        $(#[$struct_meta])*
        pub struct $name {
            $(#[$kind_meta])*
            pub kind: $kind_ty,
            $(#[$field_meta])*
            pub field: &'static str,
            $(#[$pos_meta])*
            pub position: usize,
            $(
                $(#[$extra_meta])*
                pub $extra_name: $extra_ty,
            )*
        }

        $crate::define_positioned_error!(
            @impls $name, position, $fmt $(, $suffix)?
        );
    };
    (@impls $name:ident, $pos_field:ident, $fmt:literal) => {
        impl $name {
            /// Stable machine-readable refusal code.
            pub const fn code(&self) -> &'static str {
                self.kind.code()
            }
        }

        impl ::core::fmt::Display for $name {
            fn fmt(&self, f: &mut ::core::fmt::Formatter<'_>) -> ::core::fmt::Result {
                ::core::write!(f, $fmt, self.code(), self.field, self.$pos_field)
            }
        }

        impl ::std::error::Error for $name {}
    };
    (@impls $name:ident, $pos_field:ident, $fmt:literal, $suffix:ident) => {
        impl $name {
            /// Stable machine-readable refusal code.
            pub const fn code(&self) -> &'static str {
                self.kind.code()
            }
        }

        impl ::core::fmt::Display for $name {
            fn fmt(&self, f: &mut ::core::fmt::Formatter<'_>) -> ::core::fmt::Result {
                ::core::write!(f, $fmt, self.code(), self.field, self.$pos_field)?;
                if let ::core::option::Option::Some(ref suffix) = self.$suffix {
                    ::core::write!(f, " ({suffix})")?;
                }
                ::core::result::Result::Ok(())
            }
        }

        impl ::std::error::Error for $name {}
    };
}

#[cfg(test)]
mod tests {
    use std::error::Error;

    #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
    pub enum SampleKind {
        Malformed,
        Truncated,
    }

    impl SampleKind {
        const fn code(self) -> &'static str {
            match self {
                Self::Malformed => "ERR_SAMPLE_MALFORMED",
                Self::Truncated => "ERR_SAMPLE_TRUNCATED",
            }
        }
    }

    define_positioned_error! {
        /// Offset-based sample error with ordering and Copy.
        #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
        pub struct OffsetSampleError {
            /// Failure family.
            pub kind: SampleKind,
            /// Byte offset.
            pub offset: usize,
            /// Field name.
            pub field: &'static str,
        }
        format: "{} in {} at byte {}",
    }

    define_positioned_error! {
        /// Position-based sample error using admission format.
        #[derive(Debug, Clone, Copy, PartialEq, Eq)]
        pub struct AdmissionSampleError {
            /// Failure family.
            pub kind: SampleKind,
            /// Field name.
            pub field: &'static str,
            /// Position index.
            pub position: usize,
        }
        format: "{} at {} position {}",
    }

    define_positioned_error! {
        /// Position-based sample error using environment format.
        #[derive(Debug, Clone, PartialEq, Eq)]
        pub struct EnvironmentSampleError {
            /// Failure family.
            pub kind: SampleKind,
            /// Field name.
            pub field: &'static str,
            /// Position index.
            pub position: usize,
        }
        format: "{} in {} at position {}",
    }

    define_positioned_error! {
        /// Position-based sample error using recorder item format.
        #[derive(Debug, Clone, Copy, PartialEq, Eq)]
        pub struct RecorderSampleError {
            /// Failure family.
            pub kind: SampleKind,
            /// Field name.
            pub field: &'static str,
            /// Item position.
            pub position: usize,
        }
        format: "{} in {} at item {}",
    }

    define_positioned_error! {
        /// Position-based sample error with extra field not shown in Display.
        #[derive(Debug, Clone, Copy, PartialEq, Eq)]
        pub struct ExtraFieldSampleError {
            /// Failure family.
            pub kind: SampleKind,
            /// Field name.
            pub field: &'static str,
            /// Position index.
            pub position: usize,
            /// Optional extra detail.
            pub detail: Option<u32>,
        }
        format: "{} at {} position {}",
    }

    define_positioned_error! {
        /// Position-based sample error with optional Display suffix.
        #[derive(Debug, Clone, Copy, PartialEq, Eq)]
        pub struct SuffixSampleError {
            /// Failure family.
            pub kind: SampleKind,
            /// Field name.
            pub field: &'static str,
            /// Position index.
            pub position: usize,
            /// Optional nested error.
            pub nested: Option<AdmissionSampleError>,
        }
        format: "{} at {} position {}",
        optional_suffix: nested,
    }

    #[test]
    fn offset_layout_display_const_code_and_ord() {
        const ERR: OffsetSampleError = OffsetSampleError {
            kind: SampleKind::Malformed,
            offset: 12,
            field: "header.magic",
        };
        const CODE: &str = ERR.code();
        assert_eq!(CODE, "ERR_SAMPLE_MALFORMED");
        assert_eq!(
            ERR.to_string(),
            "ERR_SAMPLE_MALFORMED in header.magic at byte 12"
        );

        let later = OffsetSampleError {
            kind: SampleKind::Malformed,
            offset: 24,
            field: "a",
        };
        assert!(ERR < later);

        let as_error: &dyn Error = &ERR;
        assert_eq!(as_error.to_string(), ERR.to_string());
    }

    #[test]
    fn position_layouts_cover_all_three_display_templates() {
        let admission = AdmissionSampleError {
            kind: SampleKind::Truncated,
            field: "events",
            position: 3,
        };
        assert_eq!(admission.code(), "ERR_SAMPLE_TRUNCATED");
        assert_eq!(
            admission.to_string(),
            "ERR_SAMPLE_TRUNCATED at events position 3"
        );

        let env = EnvironmentSampleError {
            kind: SampleKind::Malformed,
            field: "run_root",
            position: 7,
        };
        assert_eq!(
            env.to_string(),
            "ERR_SAMPLE_MALFORMED in run_root at position 7"
        );

        let recorder = RecorderSampleError {
            kind: SampleKind::Truncated,
            field: "operations",
            position: 5,
        };
        assert_eq!(
            recorder.to_string(),
            "ERR_SAMPLE_TRUNCATED in operations at item 5"
        );
    }

    #[test]
    fn extra_field_without_suffix_preserves_display() {
        let err = ExtraFieldSampleError {
            kind: SampleKind::Malformed,
            field: "storage",
            position: 2,
            detail: Some(42),
        };
        assert_eq!(err.detail, Some(42));
        assert_eq!(
            err.to_string(),
            "ERR_SAMPLE_MALFORMED at storage position 2"
        );
    }

    #[test]
    fn optional_suffix_renders_only_when_present() {
        let without = SuffixSampleError {
            kind: SampleKind::Malformed,
            field: "rows",
            position: 1,
            nested: None,
        };
        assert_eq!(
            without.to_string(),
            "ERR_SAMPLE_MALFORMED at rows position 1"
        );

        let nested = AdmissionSampleError {
            kind: SampleKind::Truncated,
            field: "versions",
            position: 0,
        };
        let with = SuffixSampleError {
            kind: SampleKind::Malformed,
            field: "crash_oracle",
            position: 4,
            nested: Some(nested),
        };
        assert_eq!(
            with.to_string(),
            "ERR_SAMPLE_MALFORMED at crash_oracle position 4 (ERR_SAMPLE_TRUNCATED at versions position 0)"
        );
    }
}
