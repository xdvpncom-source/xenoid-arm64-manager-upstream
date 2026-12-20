#include <GLES3/gl32.h>
#include <stdlib.h>
#include <unistd.h>

/* Model the wrong API export appearing first in RTLD_NEXT lookup order. */
uid_t xenoid_graphics_test_uid(void) { return 0; }
const GLubyte *glGetString(GLenum name) { (void)name; abort(); }
const GLubyte *glGetStringi(GLenum name, GLuint index) { (void)name; (void)index; abort(); }
void glGetIntegerv(GLenum name, GLint *value) { (void)name; (void)value; abort(); }
void glGetFloatv(GLenum name, GLfloat *value) { (void)name; (void)value; abort(); }
void glGetBooleanv(GLenum name, GLboolean *value) { (void)name; (void)value; abort(); }
void glGetInteger64v(GLenum name, GLint64 *value) { (void)name; (void)value; abort(); }
#include <EGL/egl.h>
const char *eglQueryString(EGLDisplay display, EGLint name) { (void)display; (void)name; abort(); }
__eglMustCastToProperFunctionPointerType eglGetProcAddress(const char *name) { (void)name; abort(); }
