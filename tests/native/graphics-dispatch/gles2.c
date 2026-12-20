#include <EGL/egl.h>
#include <GLES3/gl32.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

static _Thread_local unsigned context;
static _Thread_local GLenum error;

void fixture_set_context(unsigned value) { context = value; }
EGLContext eglGetCurrentContext(void) { return (EGLContext)(uintptr_t)context; }
GLenum glGetError(void) { GLenum result = error; error = GL_NO_ERROR; return result; }

const GLubyte *glGetString(GLenum name) {
    if (!context) { error = GL_INVALID_OPERATION; return NULL; }
    if (name == GL_VERSION) return (const GLubyte *)"OpenGL ES 3.2 dispatch fixture";
    error = GL_INVALID_ENUM;
    return NULL;
}
const GLubyte *glGetStringi(GLenum name, GLuint index) {
    if (!context) { error = GL_INVALID_OPERATION; return NULL; }
    if (name == GL_EXTENSIONS && index == 0) return (const GLubyte *)"GL_EXT_dispatch_fixture";
    error = GL_INVALID_ENUM;
    return NULL;
}

#define STATE_QUERY(function, type, result) \
    void function(GLenum name, type *value) { \
        if (!context) { error = GL_INVALID_OPERATION; return; } \
        if (name != GL_MAX_TEXTURE_SIZE) { error = GL_INVALID_ENUM; return; } \
        if (value) *value = result; \
    }
STATE_QUERY(glGetIntegerv, GLint, 4096)
STATE_QUERY(glGetFloatv, GLfloat, 4096)
STATE_QUERY(glGetBooleanv, GLboolean, GL_TRUE)
STATE_QUERY(glGetInteger64v, GLint64, 4096)

const char *eglQueryString(EGLDisplay display, EGLint name) {
    return display != EGL_NO_DISPLAY && name == EGL_VENDOR ? "EGL dispatch fixture" : NULL;
}
__eglMustCastToProperFunctionPointerType eglGetProcAddress(const char *name) {
    return name && strcmp(name, "glGetString") == 0 ?
        (__eglMustCastToProperFunctionPointerType)glGetString : NULL;
}
